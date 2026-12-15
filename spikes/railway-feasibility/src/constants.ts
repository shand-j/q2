export const COGLABS = {
  projectId: "802fca7b-64fb-4582-8f76-b8fb15181cfb",
  projectName: "coglabs",
  productionEnvironmentId: "a5695c0b-a63c-4b7b-bbae-b5c5e979e70f",
  webServiceId: "85410636-4536-4368-a968-c1c171ca579a",
  baselineDeploymentId: "51b00279-b6f8-407f-9d59-3282afbda4e7",
  recommendedValidationEnvironmentName: "q-agent-validation",
} as const;

export const DEFAULT_GRAPHQL_ENDPOINT = "https://backboard.railway.com/graphql/v2";

export const CONTROL_PLANE_DOMAINS = [
  "backboard.railway.com",
  "railway.com",
  "www.railway.com",
  "api.railway.app",
  "ssh.railway.com",
] as const;

export interface PinnedImageProfile {
  id: string;
  image: string;
  description: string;
}

export const PINNED_IMAGES = {
  unitDebian: {
    id: "unit-debian-bookworm-slim",
    image: "debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e",
    description: "Minimal Debian bookworm-slim for bootstrap, nftables, and lifecycle probes",
  },
  unitPython: {
    id: "unit-python-3.11-slim",
    image: "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34",
    description: "Python 3.11 slim for deterministic unit test reproducibility runs",
  },
  unitNode: {
    id: "unit-node-22-bookworm-slim",
    image: "node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070",
    description: "Node 22 bookworm-slim for deterministic JS unit runs",
  },
  playwright: {
    id: "playwright-v1.49.1-noble",
    image: "mcr.microsoft.com/playwright:v1.49.1-noble@sha256:70e367e0cbf60340a5b5fd562f6247a34eb3196efab9f88a3dd56482d9fe09d2",
    description: "Pinned Playwright v1.49.1 (Ubuntu Noble) browser runner",
  },
  k6: {
    id: "k6-0.54.0",
    image: "ghcr.io/grafana/k6:0.54.0@sha256:1f40432b1cbe7234e977f96c362c9bc550a2d2b583d014dd8669fe40d3e9e755",
    description: "Pinned k6 0.54.0 load runner (requires /bin/sh check on Railway)",
  },
} as const satisfies Record<string, PinnedImageProfile>;

export const FORBIDDEN_ENV_PATTERNS = [
  /^RAILWAY_/i,
  /TOKEN/i,
  /SECRET/i,
  /PASSWORD/i,
  /PRIVATE_KEY/i,
  /^AWS_/i,
  /^GOOGLE_/i,
  /^GCP_/i,
  /^AZURE_/i,
  /^GITHUB_TOKEN$/i,
  /^GH_TOKEN$/i,
  /^SSH_/i,
] as const;

export const FORBIDDEN_HOST_PATHS = [
  "/var/run/docker.sock",
  "/run/docker.sock",
  "/run/containerd/containerd.sock",
  "/proc/1/root",
  "/sys/kernel",
] as const;
