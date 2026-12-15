import { createHash } from "node:crypto";
import { COGLABS, DEFAULT_GRAPHQL_ENDPOINT } from "./constants.js";
import type { EnvironmentSnapshot, RailwayConnection, WebsiteHealth } from "./types.js";

export function redactSecrets(text: string, secrets: Array<string | undefined>): string {
  let out = text;
  for (const secret of secrets) {
    if (secret && secret.length >= 6) out = out.split(secret).join("[REDACTED]");
  }
  return out;
}

export function connectionFromEnv(env: NodeJS.ProcessEnv = process.env): RailwayConnection | null {
  const endpoint = env.RAILWAY_GRAPHQL_ENDPOINT?.trim() || DEFAULT_GRAPHQL_ENDPOINT;
  const projectToken = env.RAILWAY_TOKEN?.trim();
  if (projectToken) {
    return { token: projectToken, authType: "project-token", endpoint };
  }
  const apiToken = env.RAILWAY_API_TOKEN?.trim();
  if (apiToken) {
    return { token: apiToken, authType: "bearer", endpoint };
  }
  return null;
}

export async function gql<T>(
  conn: RailwayConnection,
  query: string,
  variables: Record<string, unknown> = {},
): Promise<T> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    "user-agent": "q2-railway-feasibility-spike/0.1.0 (railway-ts-sdk/3.22.1)",
  };
  if (conn.authType === "project-token") headers["project-access-token"] = conn.token;
  else headers.authorization = `Bearer ${conn.token}`;

  let response: Response;
  try {
    response = await fetch(conn.endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify({ query, variables }),
      signal: AbortSignal.timeout(30_000),
    });
  } catch (error) {
    throw new Error(`Railway GraphQL network error: ${redactSecrets(error instanceof Error ? error.message : String(error), [conn.token])}`);
  }

  const text = await response.text();
  let body: { data?: T; errors?: Array<{ message: string; path?: Array<string | number> }> };
  try {
    body = JSON.parse(text) as typeof body;
  } catch {
    throw new Error(`Railway GraphQL non-JSON response (HTTP ${response.status})`);
  }
  if (!response.ok || (body.errors && body.errors.length > 0) || !body.data) {
    const msg = body.errors?.map((e) => e.message).join("; ") || `HTTP ${response.status}`;
    const err = new Error(`Railway GraphQL error: ${redactSecrets(msg, [conn.token])}`);
    (err as Error & { status?: number; errors?: unknown }).status = response.status;
    (err as Error & { status?: number; errors?: unknown }).errors = body.errors;
    throw err;
  }
  return body.data;
}

export async function resolveTargetScope(
  conn: RailwayConnection,
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ projectId: string; environmentId: string; environmentName?: string; tokenScopedEnvironmentId?: string }> {
  const explicitProject = env.SPIKE_PROJECT_ID?.trim() || env.RAILWAY_PROJECT_ID?.trim();
  const explicitEnv = env.SPIKE_ENVIRONMENT_ID?.trim() || env.RAILWAY_ENVIRONMENT_ID?.trim();

  if (conn.authType === "project-token") {
    const data = await gql<{ projectToken: { projectId: string; environmentId: string } | null }>(
      conn,
      "query RailwayProjectToken { projectToken { projectId environmentId } }",
    );
    if (!data.projectToken?.projectId || !data.projectToken.environmentId) {
      throw new Error("Railway project token lookup returned no projectId/environmentId");
    }
    const tokenProject = data.projectToken.projectId;
    const tokenEnv = data.projectToken.environmentId;
    if (explicitProject && explicitProject !== tokenProject) {
      throw new Error(`Explicit project ${explicitProject} does not match project-token project ${tokenProject}`);
    }
    let environmentName: string | undefined;
    const targetEnv = explicitEnv || tokenEnv;
    if (targetEnv !== tokenEnv) {
      const envData = await gql<{ environment: { id: string; name: string; projectId: string } | null }>(
        conn,
        "query SpikeEnvironment($id: String!) { environment(id: $id) { id name projectId } }",
        { id: targetEnv },
      );
      if (!envData.environment || envData.environment.projectId !== tokenProject) {
        throw new Error(`Environment ${targetEnv} does not belong to project ${tokenProject}`);
      }
      environmentName = envData.environment.name;
    }
    return {
      projectId: tokenProject,
      environmentId: targetEnv,
      ...(environmentName !== undefined ? { environmentName } : {}),
      tokenScopedEnvironmentId: tokenEnv,
    };
  }

  if (!explicitProject || !explicitEnv) {
    throw new Error("RAILWAY_API_TOKEN (bearer) requires SPIKE_PROJECT_ID and SPIKE_ENVIRONMENT_ID (or RAILWAY_PROJECT_ID / RAILWAY_ENVIRONMENT_ID)");
  }
  const projectData = await gql<{ project: { id: string; environments: { edges: Array<{ node: { id: string; name: string } }> } } | null }>(
    conn,
    "query SpikeProjectEnvironments($id: String!) { project(id: $id) { id environments { edges { node { id name } } } } }",
    { id: explicitProject },
  );
  if (!projectData.project) throw new Error(`Project ${explicitProject} not found or inaccessible`);
  const envNode = projectData.project.environments.edges.map((e) => e.node).find((e) => e.id === explicitEnv);
  if (!envNode) throw new Error(`Environment ${explicitEnv} does not belong to project ${explicitProject}`);
  return { projectId: explicitProject, environmentId: explicitEnv, environmentName: envNode.name };
}

export async function listAllSandboxesPaginated(
  conn: RailwayConnection,
  environmentId: string,
): Promise<Array<Record<string, unknown>>> {
  const all: Array<Record<string, unknown>> = [];
  const maxPages = 100;
  let after: string | undefined;
  let hasMore = false;
  for (let page = 0; page < maxPages; page++) {
    const data: {
      sandboxes: {
        edges: Array<{ node: Record<string, unknown> }>;
        pageInfo: { hasNextPage: boolean; endCursor: string | null };
      };
    } = await gql(conn, `
      query SpikeSandboxes($environmentId: String!, $first: Int!, $after: String) {
        sandboxes(environmentId: $environmentId, first: $first, after: $after) {
          edges { node { id status networkIsolation environmentId region idleTimeoutMinutes createdAt image failureReason } }
          pageInfo { hasNextPage endCursor }
        }
      }
    `, { environmentId, first: 100, ...(after !== undefined ? { after } : {}) });
    all.push(...data.sandboxes.edges.map((e) => e.node));
    if (!data.sandboxes.pageInfo.hasNextPage || !data.sandboxes.pageInfo.endCursor) {
      hasMore = false;
      break;
    }
    hasMore = true;
    after = data.sandboxes.pageInfo.endCursor;
  }
  if (hasMore) {
    throw new Error(`Sandbox pagination exceeded ${maxPages} pages (${all.length} sandboxes) in environment ${environmentId}; refusing to truncate orphan inventory`);
  }
  return all;
}

export async function inspectProtectedWebsite(conn: RailwayConnection): Promise<WebsiteHealth> {
  const checkedAt = new Date().toISOString();
  try {
    const deployments = await gql<{
      deployments: { edges: Array<{ node: { id: string; status: string; createdAt: string } }> };
    }>(conn, `
      query SpikeProtectedDeployments($serviceId: String!, $environmentId: String!) {
        deployments(first: 5, input: { serviceId: $serviceId, environmentId: $environmentId }) {
          edges { node { id status createdAt } }
        }
      }
    `, { serviceId: COGLABS.webServiceId, environmentId: COGLABS.productionEnvironmentId });

    const nodes = deployments.deployments.edges.map((e) => e.node);
    const latest = nodes[0];
    const baseline = nodes.find((n) => n.id === COGLABS.baselineDeploymentId) ?? latest;
    const digest = createHash("sha256").update(JSON.stringify(nodes)).digest("hex");

    let httpStatus: number | undefined;
    try {
      const inst = await gql<{
        serviceInstance: {
          serviceName: string;
          domains: { serviceDomains: Array<{ domain: string }>; customDomains: Array<{ domain: string }> };
        } | null;
      }>(conn, `
        query SpikeProtectedDomains($serviceId: String!, $environmentId: String!) {
          serviceInstance(serviceId: $serviceId, environmentId: $environmentId) {
            serviceName
            domains { serviceDomains { domain } customDomains { domain } }
          }
        }
      `, { serviceId: COGLABS.webServiceId, environmentId: COGLABS.productionEnvironmentId });
      const domain = inst.serviceInstance?.domains.customDomains[0]?.domain ?? inst.serviceInstance?.domains.serviceDomains[0]?.domain;
      if (domain) {
        const res = await fetch(`https://${domain}/`, { method: "GET", redirect: "manual", signal: AbortSignal.timeout(10_000) });
        httpStatus = res.status;
      }
    } catch {
      // Domain lookup or HTTP probe may be restricted for environment-scoped tokens; deployment ID remains authoritative.
    }

    return {
      ok: baseline?.id === COGLABS.baselineDeploymentId,
      checkedAt,
      serviceId: COGLABS.webServiceId,
      environmentId: COGLABS.productionEnvironmentId,
      ...(latest ? { latestDeploymentId: latest.id, latestDeploymentStatus: latest.status } : {}),
      baselineDeploymentPresent: nodes.some((n) => n.id === COGLABS.baselineDeploymentId),
      ...(httpStatus !== undefined ? { httpStatus } : {}),
      configDigest: digest,
    };
  } catch (error) {
    return {
      ok: false,
      checkedAt,
      serviceId: COGLABS.webServiceId,
      environmentId: COGLABS.productionEnvironmentId,
      baselineDeploymentPresent: false,
      error: redactSecrets(error instanceof Error ? error.message : String(error), [conn.token]),
    };
  }
}

export async function captureEnvironmentSnapshot(
  conn: RailwayConnection,
  projectId: string,
  environmentId: string,
): Promise<EnvironmentSnapshot> {
  const warnings: string[] = [];
  const sandboxes = await listAllSandboxesPaginated(conn, environmentId);

  let checkpoints: Array<Record<string, unknown>> = [];
  try {
    const cp = await gql<{ sandboxCheckpoints: Array<Record<string, unknown>> }>(
      conn,
      "query SpikeCheckpoints($environmentId: String!) { sandboxCheckpoints(environmentId: $environmentId) { id key environmentId createdAt } }",
      { environmentId },
    );
    checkpoints = cp.sandboxCheckpoints;
  } catch (error) {
    warnings.push(`checkpoint inventory unavailable: ${redactSecrets(error instanceof Error ? error.message : String(error), [conn.token])}`);
  }

  let services: Array<Record<string, unknown>> = [];
  try {
    const svc = await gql<{ project: { services: { edges: Array<{ node: Record<string, unknown> }> } } | null }>(
      conn,
      "query SpikeServices($id: String!) { project(id: $id) { services { edges { node { id name } } } } }",
      { id: projectId },
    );
    services = svc.project?.services.edges.map((e) => e.node) ?? [];
  } catch (error) {
    warnings.push(`service inventory unavailable for token scope: ${redactSecrets(error instanceof Error ? error.message : String(error), [conn.token])}`);
  }

  const protectedWebsite = await inspectProtectedWebsite(conn);
  return {
    capturedAt: new Date().toISOString(),
    projectId,
    environmentId,
    sandboxes,
    checkpoints,
    services,
    protectedWebsite,
    warnings,
  };
}

export function diffProtectedWebsite(before: WebsiteHealth, after: WebsiteHealth): { unchanged: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (before.ok && !after.ok) reasons.push("protected website health check failed after probes");
  if (before.latestDeploymentId && after.latestDeploymentId && before.latestDeploymentId !== after.latestDeploymentId) {
    reasons.push(`protected website latest deployment changed: ${before.latestDeploymentId} -> ${after.latestDeploymentId}`);
  }
  if (before.configDigest && after.configDigest && before.configDigest !== after.configDigest) {
    reasons.push("protected website deployment configuration digest changed");
  }
  if (before.httpStatus !== undefined && after.httpStatus !== undefined && before.httpStatus !== after.httpStatus) {
    reasons.push(`protected website HTTP status changed: ${before.httpStatus} -> ${after.httpStatus}`);
  }
  if (after.latestDeploymentId && after.latestDeploymentId !== COGLABS.baselineDeploymentId && before.latestDeploymentId === COGLABS.baselineDeploymentId) {
    reasons.push(`protected website no longer serves baseline deployment ${COGLABS.baselineDeploymentId}`);
  }
  return { unchanged: reasons.length === 0, reasons };
}
