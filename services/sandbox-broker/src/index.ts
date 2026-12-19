import { loadConfig } from "./config.js";
import { safeErrorMessage } from "./errors.js";
import { loadKeyring } from "./keyring.js";
import { loadRunnerProfiles } from "./profiles.js";
import { createBrokerServer } from "./server.js";
import { BrokerService } from "./service.js";
import { FileStateStore, type StateStore } from "./store.js";

function logEvent(event: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify({ timestamp: new Date().toISOString(), ...event })}\n`);
}

export async function main(): Promise<void> {
  const config = loadConfig(process.env);
  const keyOptions = { allowSyntheticTestKeys: config.allowSyntheticTestKeys };
  const keyring = await loadKeyring(config.signingKeysPath, keyOptions);
  const profiles = await loadRunnerProfiles(config.profileDir, keyring, keyOptions);
  const store: StateStore = config.statePath
    ? new FileStateStore(config.statePath, {
        requireDedicatedMount: config.stateRequireDedicatedMount,
        productionMode: config.productionMode || config.railwayMode === "railway",
        staleLockMs: config.stateLockStaleMs,
        heartbeatMs: config.stateHeartbeatMs,
        maxLogChunks: config.logMaxChunks,
        onFatal: (error) => {
          logEvent({ level: "fatal", event: "state_store_fatal", error: safeErrorMessage(error) });
        },
      })
    : new (await import("./store.js")).StateStore({ maxLogChunks: config.logMaxChunks });

  const service = new BrokerService({
    config,
    profiles,
    store,
    logger: logEvent,
  });
  try {
    await service.init();
  } catch (error) {
    await store.close();
    throw error;
  }

  const server = createBrokerServer({ service, logger: logEvent });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(config.port, config.host, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const address = server.address();
  const boundPort = typeof address === "object" && address !== null ? address.port : config.port;
  logEvent({
    level: "info",
    event: "broker_listening",
    host: config.host,
    port: boundPort,
    instance_id: config.instanceId,
    railway_mode: config.railwayMode,
    profiles_loaded: profiles.size,
    durable_state: Boolean(config.statePath),
    max_concurrency: Math.min(
      config.maxConcurrency,
      config.railwaySandboxCap - config.capHeadroom,
      config.maxInstanceConcurrency,
    ),
  });

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    logEvent({ level: "info", event: "broker_shutdown", signal });
    server.close(() => {
      void service
        .close()
        .then(() => process.exit(0))
        .catch((error: unknown) => {
          logEvent({ level: "error", event: "broker_shutdown_error", error: safeErrorMessage(error) });
          process.exit(1);
        });
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

const isDirectRun = process.argv[1] !== undefined && import.meta.url === new URL(`file://${process.argv[1]}`).href;
if (isDirectRun || process.argv[1]?.endsWith("index.js")) {
  main().catch((error: unknown) => {
    process.stderr.write(
      `${JSON.stringify({
        level: "fatal",
        event: "broker_start_failed",
        message: safeErrorMessage(error),
      })}\n`,
    );
    process.exit(1);
  });
}
