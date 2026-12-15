import type {
  AppModule,
  ClientCompany,
  ItsmWorkspaceState,
  Ticket,
  UserProfile,
  UserRole,
} from '../types/itsm';

export const USER_ROLE_LABELS: Record<UserRole, string> = {
  master: 'Dono do Sistema (Master)',
  admin: 'Administrador da Empresa',
  agent: 'Usuário Técnico',
  requester: 'Cliente / Solicitante',
};

export const USER_ROLE_SHORT_LABELS: Record<UserRole, string> = {
  master: 'MASTER',
  admin: 'ADMIN',
  agent: 'TÉCNICO',
  requester: 'CLIENTE',
};

export function isMasterRole(role: UserRole): boolean {
  return role === 'master';
}

export function isMasterOrAdmin(role: UserRole): boolean {
  return role === 'master' || role === 'admin';
}

export function isInternalStaff(role: UserRole): boolean {
  return role === 'master' || role === 'admin' || role === 'agent';
}

/**
 * Retorna a lista de clientIds acessíveis para o usuário autenticado,
 * ou `null` quando o acesso é irrestrito (Master global ou Técnico multi-cliente).
 *
 * - `master`: `null` (acesso irrestrito a todas as empresas, matrizes e filiais)
 * - `admin`: vê APENAS sua própria empresa (Matriz) e todas as suas Filiais vinculadas
 * - `agent`: se vinculado a uma empresa (`clientId`), restringe à Matriz+Filiais dela; se técnico global MSP, `null`
 * - `requester`: vê apenas sua empresa/filial (`[user.clientId]`)
 */
export function resolveCompanyScopeIds(
  user: Pick<UserProfile, 'role' | 'clientId'>,
  clients: ClientCompany[]
): string[] | null {
  if (user.role === 'master') {
    return null;
  }

  if (user.role === 'agent') {
    if (!user.clientId) return null;
    const own = clients.find((c) => c.id === user.clientId);
    const matrizId = own?.parentClientId || user.clientId;
    const ids = new Set<string>([user.clientId, matrizId]);
    for (const c of clients) {
      if (c.parentClientId === matrizId) ids.add(c.id);
    }
    return Array.from(ids);
  }

  if (user.role === 'admin') {
    if (!user.clientId) return [];
    const own = clients.find((c) => c.id === user.clientId);
    const matrizId = own?.parentClientId || user.clientId;
    const ids = new Set<string>([user.clientId, matrizId]);
    for (const c of clients) {
      if (c.parentClientId === matrizId || c.id === matrizId) {
        ids.add(c.id);
      }
    }
    return Array.from(ids);
  }

  // requester (Cliente)
  if (!user.clientId) return [];
  return [user.clientId];
}

export function getAccessibleClients(
  user: Pick<UserProfile, 'role' | 'clientId'>,
  clients: ClientCompany[]
): ClientCompany[] {
  const scopeIds = resolveCompanyScopeIds(user, clients);
  if (scopeIds === null) return clients;
  const set = new Set(scopeIds);
  return clients.filter((c) => set.has(c.id));
}

export function canAccessModule(role: UserRole, module: AppModule): boolean {
  if (role === 'master') return true;

  if (role === 'admin') {
    return true;
  }

  if (role === 'agent') {
    return (
      module === 'home' ||
      module === 'dashboard' ||
      module === 'feed' ||
      module === 'tickets' ||
      module === 'portal' ||
      module === 'catalog' ||
      module === 'monitoring' ||
      module === 'cmdb' ||
      module === 'changes' ||
      module === 'knowledge'
    );
  }

  // requester (Cliente)
  return (
    module === 'portal' ||
    module === 'tickets' ||
    module === 'catalog' ||
    module === 'knowledge'
  );
}

export function getDefaultModuleForRole(role: UserRole): AppModule {
  if (role === 'requester') return 'portal';
  if (role === 'agent') return 'tickets';
  return 'dashboard';
}

/**
 * Filtra o estado completo do workspace no servidor (e cliente) de acordo
 * com o perfil e hierarquia Matriz/Filiais do usuário autenticado.
 */
export function scopeWorkspaceForUser(
  state: ItsmWorkspaceState,
  user: UserProfile
): ItsmWorkspaceState {
  const scopeIds = resolveCompanyScopeIds(user, state.clients);
  if (scopeIds === null && user.role !== 'requester') {
    return {
      ...state,
      activeUserId: user.id,
    };
  }

  const scopeSet = new Set(scopeIds ?? []);
  const scopedClients = state.clients.filter((c) => scopeSet.has(c.id));
  const scopedContracts = state.contracts.filter((ctr) =>
    scopeSet.has(ctr.clientId)
  );

  const scopedTickets: Ticket[] = state.tickets
    .filter((t) => {
      if (user.role === 'requester') {
        return scopeSet.has(t.clientId) || t.requesterId === user.id;
      }
      return scopeSet.has(t.clientId);
    })
    .map((t) =>
      user.role === 'requester'
        ? {
            ...t,
            comments: t.comments.filter((c) => !c.isInternal),
          }
        : t
    );

  const scopedTicketIds = new Set(scopedTickets.map((t) => t.id));

  const scopedAssets = state.assets.filter(
    (a) => Boolean(a.clientId) && scopeSet.has(a.clientId as string)
  );
  const scopedAssetIds = new Set(scopedAssets.map((a) => a.id));

  const scopedRacks = state.racks.filter(
    (r) => Boolean(r.clientId) && scopeSet.has(r.clientId as string)
  );

  const scopedCatalog = state.catalog.filter(
    (item) => !item.clientId || scopeSet.has(item.clientId)
  );

  const scopedChanges = state.changes.filter(
    (ch) =>
      ch.affectedAssetIds.length === 0 ||
      ch.affectedAssetIds.some((aid) => scopedAssetIds.has(aid))
  );

  const scopedProblems = state.problems.filter((pr) =>
    pr.linkedTicketIds.some((tid) => scopedTicketIds.has(tid))
  );

  const scopedGovProcesses = state.governanceProcesses.filter((gp) =>
    scopeSet.has(gp.clientId)
  );
  const scopedGovIds = new Set(scopedGovProcesses.map((g) => g.id));
  const scopedGovLogs = state.governanceAuditLogs.filter((l) =>
    scopedGovIds.has(l.processId)
  );

  const scopedUsers = state.users.filter((u) => {
    if (u.id === user.id) return true;
    if (u.role === 'master') return false;
    if (u.clientId) return scopeSet.has(u.clientId);
    // Técnicos globais continuam visíveis apenas para referência de atribuição
    return u.role === 'agent';
  });

  const scopedEvents = state.monitoringEvents.filter((ev) =>
    scopedAssetIds.has(ev.assetId)
  );
  const scopedStatusComponents = state.statusComponents.filter(
    (sc) => !sc.clientId || scopeSet.has(sc.clientId)
  );
  const scopedLicenses = state.softwareLicenses.filter((l) =>
    scopeSet.has(l.clientId)
  );
  const scopedSsl = state.sslCertificates.filter((s) =>
    scopeSet.has(s.clientId)
  );

  const nextActiveClientFilter =
    state.activeClientFilter !== 'all' &&
    !scopeSet.has(state.activeClientFilter)
      ? 'all'
      : state.activeClientFilter;

  return {
    ...state,
    activeUserId: user.id,
    activeClientFilter: nextActiveClientFilter,
    clients: scopedClients,
    contracts: scopedContracts,
    users: scopedUsers,
    tickets: scopedTickets,
    assets: scopedAssets,
    racks: scopedRacks,
    catalog: scopedCatalog,
    changes: scopedChanges,
    problems: scopedProblems,
    governanceProcesses: scopedGovProcesses,
    governanceAuditLogs: scopedGovLogs,
    monitoringEvents: scopedEvents,
    statusComponents: scopedStatusComponents,
    softwareLicenses: scopedLicenses,
    sslCertificates: scopedSsl,
  };
}

function mergeByScope<T extends { id: string }>(
  currentAll: T[],
  incomingScoped: T[],
  belongsToScope: (item: T) => boolean,
  canAcceptNew: (item: T) => boolean
): T[] {
  const outsideScope = currentAll.filter((item) => !belongsToScope(item));
  const currentScopedIds = new Set(
    currentAll.filter(belongsToScope).map((i) => i.id)
  );
  const validIncoming = incomingScoped.filter(
    (item) => currentScopedIds.has(item.id) || canAcceptNew(item)
  );
  return [...validIncoming, ...outsideScope];
}

/**
 * Aplica atualizações de workspace enviadas pelo cliente preservando
 * estritamente o isolamento multi-tenant e as restrições do perfil no servidor.
 */
export function mergeScopedWorkspaceUpdate(
  currentFull: ItsmWorkspaceState,
  incoming: ItsmWorkspaceState,
  user: UserProfile
): ItsmWorkspaceState {
  if (user.role === 'master') {
    return {
      ...incoming,
      activeUserId: user.id,
    };
  }

  const scopeIds = resolveCompanyScopeIds(user, currentFull.clients);

  // Solicitante (Cliente): cria chamados próprios e envia respostas públicas / CSAT nos chamados da sua unidade
  if (user.role === 'requester') {
    const scopeSet = new Set(scopeIds ?? []);
    const currentTicketMap = new Map(currentFull.tickets.map((t) => [t.id, t]));
    const mergedTickets = mergeByScope(
      currentFull.tickets,
      incoming.tickets.map((t) => {
        const prev = currentTicketMap.get(t.id);
        if (!prev) {
          return {
            ...t,
            comments: t.comments.filter((c) => !c.isInternal),
          };
        }
        // Preserva notas internas e impede alteração direta de campos operacionais pelo perfil Cliente
        const internalComments = prev.comments.filter((c) => c.isInternal);
        const prevPublicIds = new Set(
          prev.comments.filter((c) => !c.isInternal).map((c) => c.id)
        );
        const prevPublicComments = prev.comments.filter((c) => !c.isInternal);
        const addedPublicComments = t.comments
          .filter((c) => !c.isInternal && !prevPublicIds.has(c.id))
          .map((c) => ({
            ...c,
            isInternal: false,
            authorId: user.id,
            authorName: user.name,
          }));

        const prevHistoryIds = new Set(prev.history.map((h) => h.id));
        const addedHistory = t.history.filter(
          (h) => !prevHistoryIds.has(h.id)
        );

        return {
          ...prev,
          updatedAt:
            addedPublicComments.length > 0 || (!prev.csat && t.csat)
              ? t.updatedAt
              : prev.updatedAt,
          csat: !prev.csat && t.csat ? t.csat : prev.csat,
          comments: [
            ...prevPublicComments,
            ...addedPublicComments,
            ...internalComments,
          ].sort(
            (a, b) =>
              new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime()
          ),
          history: [...prev.history, ...addedHistory],
        };
      }),
      (t) => scopeSet.has(t.clientId) || t.requesterId === user.id,
      (t) => scopeSet.has(t.clientId) && t.requesterId === user.id
    );

    return {
      ...currentFull,
      activeUserId: user.id,
      tickets: mergedTickets,
      notifications: incoming.notifications,
      feedPosts: incoming.feedPosts,
    };
  }

  // Usuário Técnico (agent): abre e opera chamados, ativos, problemas, mudanças e KB,
  // sem alterar carteira de clientes, contratos, SLAs globais, regras de sistema ou usuários.
  if (user.role === 'agent') {
    if (scopeIds === null) {
      return {
        ...currentFull,
        activeUserId: user.id,
        activeClientFilter: incoming.activeClientFilter,
        shiftStartedAt: incoming.shiftStartedAt,
        shiftAccumulatedSeconds: incoming.shiftAccumulatedSeconds,
        tickets: incoming.tickets,
        assets: incoming.assets,
        racks: incoming.racks,
        changes: incoming.changes,
        problems: incoming.problems,
        articles: incoming.articles,
        feedPosts: incoming.feedPosts,
        notifications: incoming.notifications,
        statusComponents: incoming.statusComponents,
      };
    }
    const scopeSet = new Set(scopeIds);
    return {
      ...currentFull,
      activeUserId: user.id,
      tickets: mergeByScope(
        currentFull.tickets,
        incoming.tickets,
        (t) => scopeSet.has(t.clientId),
        (t) => scopeSet.has(t.clientId)
      ),
      assets: mergeByScope(
        currentFull.assets,
        incoming.assets,
        (a) => Boolean(a.clientId) && scopeSet.has(a.clientId as string),
        (a) => Boolean(a.clientId) && scopeSet.has(a.clientId as string)
      ),
      articles: incoming.articles,
      feedPosts: incoming.feedPosts,
      notifications: incoming.notifications,
    };
  }

  // Administrador da Empresa (admin): gerencia apenas sua Matriz + Filiais
  const scopeSet = new Set(scopeIds ?? []);

  // Permite criar novas Filiais desde que parentClientId pertença ao seu grupo Matriz
  const incomingAllowedClientIds = new Set(scopeSet);
  for (const c of incoming.clients) {
    if (c.parentClientId && scopeSet.has(c.parentClientId)) {
      incomingAllowedClientIds.add(c.id);
    }
  }

  const mergedClients = mergeByScope(
    currentFull.clients,
    incoming.clients.map((c) => {
      // Impede admin de mudar parentClientId para fora da sua Matriz
      if (!scopeSet.has(c.id) && c.parentClientId && scopeSet.has(c.parentClientId)) {
        return { ...c, companyType: 'filial' as const };
      }
      return c;
    }),
    (c) => scopeSet.has(c.id),
    (c) => Boolean(c.parentClientId && scopeSet.has(c.parentClientId))
  );

  const mergedUsers = mergeByScope(
    currentFull.users,
    incoming.users
      .filter((u) => u.role !== 'master')
      .map((u) =>
        u.role === 'admin' && (!u.clientId || !incomingAllowedClientIds.has(u.clientId))
          ? { ...u, clientId: user.clientId }
          : u
      ),
    (u) => Boolean(u.clientId && scopeSet.has(u.clientId)),
    (u) =>
      u.role !== 'master' &&
      Boolean(u.clientId && incomingAllowedClientIds.has(u.clientId))
  );

  return {
    ...currentFull,
    activeUserId: user.id,
    activeClientFilter: incoming.activeClientFilter,
    shiftStartedAt: incoming.shiftStartedAt,
    shiftAccumulatedSeconds: incoming.shiftAccumulatedSeconds,
    clients: mergedClients,
    contracts: mergeByScope(
      currentFull.contracts,
      incoming.contracts,
      (ctr) => scopeSet.has(ctr.clientId),
      (ctr) => incomingAllowedClientIds.has(ctr.clientId)
    ),
    users: mergedUsers,
    tickets: mergeByScope(
      currentFull.tickets,
      incoming.tickets,
      (t) => scopeSet.has(t.clientId),
      (t) => incomingAllowedClientIds.has(t.clientId)
    ),
    assets: (() => {
      const mergedAssets = mergeByScope(
        currentFull.assets,
        incoming.assets,
        (a) => Boolean(a.clientId) && scopeSet.has(a.clientId as string),
        (a) => Boolean(a.clientId) && incomingAllowedClientIds.has(a.clientId as string)
      );
      return mergedAssets;
    })(),
    racks: mergeByScope(
      currentFull.racks,
      incoming.racks,
      (r) => Boolean(r.clientId) && scopeSet.has(r.clientId as string),
      (r) => Boolean(r.clientId) && incomingAllowedClientIds.has(r.clientId as string)
    ),
    catalog: mergeByScope(
      currentFull.catalog,
      incoming.catalog,
      (item) => Boolean(item.clientId) && scopeSet.has(item.clientId as string),
      (item) =>
        Boolean(item.clientId) &&
        incomingAllowedClientIds.has(item.clientId as string)
    ),
    changes: (() => {
      const currentScopedAssets = new Set(
        currentFull.assets
          .filter((a) => Boolean(a.clientId) && scopeSet.has(a.clientId as string))
          .map((a) => a.id)
      );
      const incomingScopedAssets = new Set(
        incoming.assets
          .filter(
            (a) =>
              Boolean(a.clientId) &&
              incomingAllowedClientIds.has(a.clientId as string)
          )
          .map((a) => a.id)
      );
      return mergeByScope(
        currentFull.changes,
        incoming.changes,
        (ch) => ch.affectedAssetIds.some((aid) => currentScopedAssets.has(aid)),
        (ch) => ch.affectedAssetIds.some((aid) => incomingScopedAssets.has(aid))
      );
    })(),
    statusComponents: mergeByScope(
      currentFull.statusComponents,
      incoming.statusComponents,
      (sc) => Boolean(sc.clientId) && scopeSet.has(sc.clientId as string),
      (sc) =>
        Boolean(sc.clientId) &&
        incomingAllowedClientIds.has(sc.clientId as string)
    ),
    softwareLicenses: mergeByScope(
      currentFull.softwareLicenses,
      incoming.softwareLicenses,
      (l) => scopeSet.has(l.clientId),
      (l) => incomingAllowedClientIds.has(l.clientId)
    ),
    sslCertificates: mergeByScope(
      currentFull.sslCertificates,
      incoming.sslCertificates,
      (s) => scopeSet.has(s.clientId),
      (s) => incomingAllowedClientIds.has(s.clientId)
    ),
    feedPosts: incoming.feedPosts,
    notifications: incoming.notifications,
  };
}
