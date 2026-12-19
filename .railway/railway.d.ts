// Local ambient types for the Railway IaC SDK (railway@3.22.x `railway/iac`).
// Kept in-repo so `tsc --noEmit -p .railway/tsconfig.json` runs with zero root
// npm dependency changes. The Railway CLI (>= 5.42) supplies the runtime module.

declare const process: {
  env: Record<string, string | undefined>;
};

declare module "railway/iac" {
  export type VariableValue =
    | string
    | { readonly $ref: string }
    | { readonly $shared: string }
    | { readonly $preserve: true }
    | { readonly type: "reference"; readonly resource: string; readonly output: string }
    | { readonly type: "sharedReference"; readonly name: string }
    | { readonly type: "preserve" }
    | { readonly type: "literal"; readonly value: string };

  export type BucketRegion = "sjc" | "iad" | "ams" | "sin";

  export interface SourceConfig {
    type: "image" | "github" | "empty" | "template";
    image?: string;
    repo?: string;
    branch?: string;
    commitSha?: string;
    rootDirectory?: string;
    autoUpdates?: { enabled: boolean };
  }

  export type RailwayProvidedVariable =
    | "RAILWAY_PUBLIC_DOMAIN"
    | "RAILWAY_PRIVATE_DOMAIN"
    | "RAILWAY_TCP_PROXY_DOMAIN"
    | "RAILWAY_TCP_PROXY_PORT"
    | "RAILWAY_DEPLOYMENT_ID"
    | "RAILWAY_DEPLOYMENT_DRAINING_SECONDS"
    | "RAILWAY_ENVIRONMENT"
    | "RAILWAY_ENVIRONMENT_ID"
    | "RAILWAY_PROJECT_ID"
    | "RAILWAY_PROJECT_NAME"
    | "RAILWAY_SERVICE_ID"
    | "RAILWAY_SERVICE_NAME"
    | "RAILWAY_REPLICA_ID"
    | "PORT";

  export type PostgresVariable =
    | RailwayProvidedVariable
    | "DATABASE_PUBLIC_URL"
    | "DATABASE_URL"
    | "PGDATA"
    | "PGDATABASE"
    | "PGHOST"
    | "PGPASSWORD"
    | "PGPORT"
    | "PGUSER"
    | "POSTGRES_DB"
    | "POSTGRES_PASSWORD"
    | "POSTGRES_USER"
    | "SSL_CERT_DAYS";

  export type ServiceVariableRef<K extends string = string> = {
    readonly [P in K]: VariableValue;
  };

  export type SharedVariableRef = {
    readonly [name: string]: VariableValue;
  };

  export interface DatabaseVolumeConfig {
    sizeMB: number;
    region?: string;
  }

  export interface DatabaseConfig {
    region?: string;
    volume?: DatabaseVolumeConfig;
    env?: Record<string, VariableValue>;
    variables?: Record<string, VariableValue>;
  }

  export interface BucketConfig {
    region?: BucketRegion;
  }

  export interface VolumeConfig {
    region?: string;
    sizeMB?: number;
  }

  export interface DomainConfig {
    domain: string;
    port?: number;
  }

  export interface ServiceTracing {
    enabled: boolean;
    autoInstrumentation?: boolean;
  }

  export interface DeployConfig {
    startCommand?: string;
    preDeployCommand?: string[];
    preDeployTimeoutSeconds?: number;
    healthcheckPath?: string;
    healthcheckTimeout?: number;
  }

  export interface ServiceConfigInput {
    source?: SourceConfig;
    root?: string;
    rootDirectory?: string;
    build?: string | { builder?: string; dockerfilePath?: string };
    start?: string;
    startCommand?: string;
    preDeploy?: string | string[];
    deploy?: DeployConfig;
    healthcheck?: string;
    healthcheckTimeout?: number;
    replicas?: number | Record<string, number>;
    regions?: Record<string, { count?: number; replicas?: number }>;
    domains?: DomainConfig[];
    volumeMounts?: Record<string, VolumeNode>;
    tracing?: ServiceTracing;
    env?: Record<string, VariableValue>;
    variables?: Record<string, VariableValue>;
  }

  export interface ResourceNodeBase {
    readonly kind: string;
    readonly name: string;
    readonly config: Record<string, unknown>;
    readonly address?: string;
    readonly type?: string;
  }

  export interface ServiceNode extends ResourceNodeBase {
    readonly kind: "service";
    readonly env: ServiceVariableRef;
  }

  export interface DatabaseNode extends ResourceNodeBase {
    readonly kind: "database";
    readonly engine: "postgres";
    readonly env: ServiceVariableRef<PostgresVariable>;
  }

  export interface BucketNode extends ResourceNodeBase {
    readonly kind: "bucket";
    readonly region: BucketRegion;
  }

  export interface VolumeNode extends ResourceNodeBase {
    readonly kind: "volume";
  }

  export interface GroupNode extends ResourceNodeBase {
    readonly kind: "group";
    readonly resources: ProjectResourceInput[];
  }

  export type ProjectResourceInput =
    | ServiceNode
    | DatabaseNode
    | BucketNode
    | VolumeNode
    | GroupNode;

  export interface ProjectVariables {
    managed?: boolean;
    ignore?: string[];
    values?: Record<string, VariableValue>;
  }

  export interface ProjectDefinition {
    name: string;
    id?: string;
    environments?: string[];
    resources?: ProjectResourceInput[];
    services?: ProjectResourceInput[];
    variables?: ProjectVariables;
  }

  export interface RailwayContextInput {
    command?: string;
    projectId?: string;
    projectName?: string;
    environmentId?: string;
    environment?: string;
    environmentName?: string;
  }

  export interface RailwayContext extends RailwayContextInput {
    randomString: (label?: string, bytes?: number) => string;
    isEnvironment: (name: string) => boolean;
    shared: SharedVariableRef;
  }

  export type RailwayProgram = (
    ctx: RailwayContext,
    project: (name: string, definition: Omit<ProjectDefinition, "name">) => ProjectDefinition,
  ) => ProjectDefinition | Promise<ProjectDefinition>;

  export function defineRailway(program: RailwayProgram): RailwayProgram;
  export function project(
    name: string,
    definition: Omit<ProjectDefinition, "name">,
  ): ProjectDefinition;
  export function createRailwayContext(input?: RailwayContextInput): RailwayContext;
  export function service<const Env extends Record<string, VariableValue> = {}>(
    name: string,
    config?: Omit<ServiceConfigInput, "env" | "variables"> & {
      env?: Env;
      variables?: Env;
    },
  ): ServiceNode & {
    readonly env: ServiceVariableRef<RailwayProvidedVariable | Extract<keyof Env, string>>;
  };
  export function postgres(
    name: string,
    config?: DatabaseConfig,
  ): DatabaseNode & { readonly env: ServiceVariableRef<PostgresVariable> };
  export function bucket(name: string, config?: BucketConfig): BucketNode;
  export function volume(name: string, config?: VolumeConfig): VolumeNode;
  export function group(name: string, resources: ProjectResourceInput[]): GroupNode[];
  export function image(
    imageName: string,
    options?: Pick<SourceConfig, "rootDirectory" | "autoUpdates">,
  ): SourceConfig;
  export function github(
    repo: string,
    options?: Omit<SourceConfig, "type" | "repo" | "image" | "autoUpdates">,
  ): SourceConfig;
  export function preserve(): VariableValue;
  export function ref(
    resource: { readonly name: string; readonly address?: string },
    output: string,
  ): VariableValue;
  export function validateGraph(graph: ProjectDefinition): string[];
}
