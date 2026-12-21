// Offline test shim mirroring the railway/iac graph builder surface.
// Used only by .railway/testing/evaluate.mjs so offline tests evaluate the real
// railway.ts without Railway credentials or the published SDK package.

export function image(imageName, options = {}) {
  return { type: "image", image: imageName, ...options };
}

export function github(repo, options = {}) {
  return { type: "github", repo, ...options };
}

export function preserve() {
  return { $preserve: true };
}

export function ref(resource, output) {
  const type = resource.type ?? resource.kind ?? "resource";
  const address = resource.address ?? `${type}.${resource.name}`;
  return { $ref: `${address}.${output}` };
}

function variableRef(prefix, name) {
  return new Proxy(
    {},
    {
      get(_target, prop) {
        if (typeof prop !== "string") return undefined;
        return { $ref: `${prefix}.${name}.${prop}` };
      },
    },
  );
}

export function service(name, config = {}) {
  return {
    kind: "service",
    name,
    config,
    env: variableRef("service", name),
  };
}

export function postgres(name, config = {}) {
  return {
    kind: "database",
    engine: "postgres",
    name,
    config,
    env: variableRef("database", name),
  };
}

export function bucket(name, config = {}) {
  return {
    kind: "bucket",
    type: "bucket",
    address: `bucket.${name}`,
    name,
    region: config.region ?? "iad",
    config,
  };
}

export function volume(name, config = {}) {
  return { kind: "volume", name, config };
}

export function group(name, resources) {
  return resources.map((resource) => ({ ...resource, group: name }));
}

export function project(name, definition = {}) {
  return { name, ...definition };
}

export function createRailwayContext(input = {}) {
  const environment = input.environment ?? input.environmentName ?? "validation";
  return {
    ...input,
    environment,
    randomString: (label = "rand", bytes = 8) => `${label}-${bytes}-synthetic`,
    isEnvironment: (name) => name === environment,
    shared: new Proxy(
      {},
      {
        get(_target, prop) {
          if (typeof prop !== "string") return undefined;
          return { $shared: prop };
        },
      },
    ),
  };
}

export function defineRailway(program) {
  return program;
}

export function validateGraph(graph) {
  const errors = [];
  const resources = graph.resources ?? graph.services ?? [];
  const seen = new Set();
  for (const resource of resources) {
    const key = `${resource.kind}:${resource.name}`;
    if (seen.has(key)) errors.push(`duplicate resource ${key}`);
    seen.add(key);
    if (resource.kind !== "service") continue;
    const source = resource.config?.source;
    if (!source) {
      errors.push(`service ${resource.name} has no source`);
      continue;
    }
    if (source.type === "image") {
      if (!/@sha256:[0-9a-f]{64}$/i.test(source.image ?? "")) {
        errors.push(`service ${resource.name} image is not digest-pinned`);
      }
    } else if (source.type === "github") {
      if (!/^[0-9a-f]{40}$/i.test(source.commitSha ?? "")) {
        errors.push(
          `service ${resource.name} github source lacks a 40-character hex commitSha`,
        );
      }
      if (source.repo !== "shand-j/q2") {
        errors.push(`service ${resource.name} github repo must be shand-j/q2`);
      }
    }
  }
  return errors;
}
