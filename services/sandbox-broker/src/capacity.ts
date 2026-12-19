import { BrokerError } from "./errors.js";

export interface WorkloadDemand {
  executionId: string;
  shardKey: string;
  instanceId: string;
  sourceKey: string;
  workload: string;
  browsers: number;
  loadGenerators: number;
  fuzzers: number;
  targets: string[];
  vus: number;
  rps: number;
  ceilings: {
    browsers: number;
    loadGenerators: number;
    fuzzers: number;
    maxVus: number;
    maxRps: number;
  };
}

interface QueuedItem {
  demand: WorkloadDemand;
  run: (leaseId: string) => Promise<void>;
}

export interface CapacityOptions {
  maxGlobal: number;
  maxInstance: number;
  maxSource: number;
  maxBrowsers: number;
  maxLoadGenerators: number;
  maxFuzzers: number;
  maxTargetConcurrency: number;
}

export class CapacityController {
  readonly #active = new Map<string, WorkloadDemand>();
  readonly #queued: QueuedItem[] = [];
  readonly #options: CapacityOptions;
  #counter = 0;
  #draining = false;

  constructor(options: CapacityOptions) {
    this.#options = options;
  }

  get activeCount(): number {
    return this.#active.size;
  }

  get queuedCount(): number {
    return this.#queued.length;
  }

  enqueue(demand: WorkloadDemand, run: (leaseId: string) => Promise<void>): { started: boolean; leaseId: string | null } {
    this.#validateDemand(demand);
    const leaseId = this.#tryStart(demand, run);
    if (leaseId) {
      return { started: true, leaseId };
    }
    this.#queued.push({ demand, run });
    return { started: false, leaseId: null };
  }

  #validateDemand(demand: WorkloadDemand): void {
    if (demand.browsers > demand.ceilings.browsers && demand.ceilings.browsers >= 0) {
      throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `Browser demand ${demand.browsers} exceeds ceiling ${demand.ceilings.browsers}`);
    }
    if (demand.loadGenerators > demand.ceilings.loadGenerators && demand.ceilings.loadGenerators >= 0) {
      throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `Load generator demand exceeds ceiling ${demand.ceilings.loadGenerators}`);
    }
    if (demand.fuzzers > demand.ceilings.fuzzers && demand.ceilings.fuzzers >= 0) {
      throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `Fuzzer demand exceeds ceiling ${demand.ceilings.fuzzers}`);
    }
    if (demand.vus > demand.ceilings.maxVus && demand.ceilings.maxVus >= 0) {
      throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `VU demand ${demand.vus} exceeds ceiling ${demand.ceilings.maxVus}`);
    }
    if (demand.rps > demand.ceilings.maxRps && demand.ceilings.maxRps >= 0) {
      throw new BrokerError("WORKLOAD_CEILING_EXCEEDED", `RPS demand ${demand.rps} exceeds ceiling ${demand.ceilings.maxRps}`);
    }
  }

  #tryStart(demand: WorkloadDemand, run: (leaseId: string) => Promise<void>): string | null {
    if (!this.canFit(demand)) {
      return null;
    }
    this.#counter += 1;
    const leaseId = `lease_${this.#counter}`;
    this.#active.set(leaseId, structuredClone(demand));
    queueMicrotask(() => {
      void Promise.resolve()
        .then(() => run(leaseId))
        .then(
          () => this.release(leaseId),
          () => this.release(leaseId),
        );
    });
    return leaseId;
  }

  release(leaseId: string): void {
    this.#active.delete(leaseId);
    this.drain();
  }

  drain(): void {
    if (this.#draining) return;
    this.#draining = true;
    try {
      let progressed = true;
      while (progressed && this.#queued.length > 0) {
        progressed = false;
        for (let i = 0; i < this.#queued.length; i += 1) {
          const item = this.#queued[i];
          if (!item) continue;
          if (this.#tryStart(item.demand, item.run)) {
            this.#queued.splice(i, 1);
            progressed = true;
            break;
          }
        }
      }
    } finally {
      this.#draining = false;
    }
  }

  cancelQueued(executionId: string): number {
    let removed = 0;
    for (let i = this.#queued.length - 1; i >= 0; i -= 1) {
      if (this.#queued[i]?.demand.executionId === executionId) {
        this.#queued.splice(i, 1);
        removed += 1;
      }
    }
    return removed;
  }

  cancelAllQueued(): number {
    const removed = this.#queued.length;
    this.#queued.length = 0;
    return removed;
  }

  releaseAll(): void {
    this.#active.clear();
    this.#queued.length = 0;
  }

  activeForInstance(instanceId: string): number {
    let count = 0;
    for (const active of this.#active.values()) {
      if (active.instanceId === instanceId) count += 1;
    }
    return count;
  }

  activeForSource(instanceId: string, sourceKey: string): number {
    let count = 0;
    for (const active of this.#active.values()) {
      if (active.instanceId === instanceId && active.sourceKey === sourceKey) count += 1;
    }
    return count;
  }

  canFit(candidate: WorkloadDemand): boolean {
    if (this.#active.size >= this.#options.maxGlobal) return false;
    let instanceCount = 0;
    let sourceCount = 0;
    let browsers = 0;
    let loadGenerators = 0;
    let fuzzers = 0;
    let vus = 0;
    let rps = 0;
    const targetCounts = new Map<string, number>();
    for (const target of candidate.targets) {
      targetCounts.set(target, 1);
    }
    for (const active of this.#active.values()) {
      browsers += active.browsers;
      loadGenerators += active.loadGenerators;
      fuzzers += active.fuzzers;
      vus += active.vus;
      rps += active.rps;
      for (const target of active.targets) {
        targetCounts.set(target, (targetCounts.get(target) ?? 0) + 1);
      }
      if (active.instanceId === candidate.instanceId) {
        instanceCount += 1;
        if (active.sourceKey === candidate.sourceKey) {
          sourceCount += 1;
        }
      }
    }
    if (instanceCount + 1 > this.#options.maxInstance || sourceCount + 1 > this.#options.maxSource) {
      return false;
    }
    if (browsers + candidate.browsers > this.#options.maxBrowsers) return false;
    if (loadGenerators + candidate.loadGenerators > this.#options.maxLoadGenerators) return false;
    if (fuzzers + candidate.fuzzers > this.#options.maxFuzzers) return false;
    if (candidate.ceilings.browsers > 0 && browsers + candidate.browsers > candidate.ceilings.browsers) return false;
    if (
      candidate.ceilings.loadGenerators > 0 &&
      loadGenerators + candidate.loadGenerators > candidate.ceilings.loadGenerators
    ) {
      return false;
    }
    if (candidate.ceilings.fuzzers > 0 && fuzzers + candidate.fuzzers > candidate.ceilings.fuzzers) return false;
    if (candidate.ceilings.maxVus > 0 && vus + candidate.vus > candidate.ceilings.maxVus) return false;
    if (candidate.ceilings.maxRps > 0 && rps + candidate.rps > candidate.ceilings.maxRps) return false;
    for (const count of targetCounts.values()) {
      if (count > this.#options.maxTargetConcurrency) return false;
    }
    return true;
  }
}
