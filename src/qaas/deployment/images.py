"""Digest pinning and builder-provenance verification for runtime images."""

from __future__ import annotations

from dataclasses import dataclass

from qaas.contracts.common import PINNED_IMAGE_RE
from qaas.deployment.errors import ImageVerificationError

DEFAULT_PLATFORM_IMAGES: dict[str, str] = {
    "controlApiImage": (
        "ghcr.io/shand-j/q2/control-api@sha256:"
        "14d8f7c0cde020cca9cf252635c1dbfb9fdf69eebb961be6b8055efc6db15c00"
    ),
    "workflowWorkerImage": (
        "ghcr.io/shand-j/q2/workflow-worker@sha256:"
        "0ac4634a23a28d9d44d222ae30b6eae7d6e548f6f0c6b116d8dbbbad18148ceb"
    ),
    "sandboxBrokerImage": (
        "ghcr.io/shand-j/q2/sandbox-broker@sha256:"
        "644076a77efbe2c651cafca6f31a55bb60143883b120a2ae05e0b6823fa23617"
    ),
    "temporalServerImage": (
        "docker.io/temporalio/auto-setup@sha256:"
        "0f8ea095b1e5c4da8aa2c37de6769f42844510d6a50b501d420f04e4033a839a"
    ),
    "temporalUiImage": (
        "docker.io/temporalio/ui@sha256:"
        "8ec1c7f5d87baddd62c7bac2f3571ec8475878c04da64e1f5336d23fde54f701"
    ),
    "otelCollectorImage": (
        "docker.io/otel/opentelemetry-collector-contrib@sha256:"
        "6aa2160cebb064e5b6d27d5f132eeba5da52a74a1c0717c69b5a9bc9680a666e"
    ),
}

DEFAULT_IMAGE_SIGNATURES: dict[str, str] = {
    "controlApiImage": "sigstore://shand-j/q2/control-api/v1",
    "workflowWorkerImage": "sigstore://shand-j/q2/workflow-worker/v1",
    "sandboxBrokerImage": "sigstore://shand-j/q2/sandbox-broker/v1",
    "temporalServerImage": "sigstore://temporalio/auto-setup/v1",
    "temporalUiImage": "sigstore://temporalio/ui/v1",
    "otelCollectorImage": "sigstore://open-telemetry/opentelemetry-collector-contrib/v1",
}

APPROVED_IMAGE_PREFIXES: tuple[str, ...] = (
    "ghcr.io/shand-j/q2/",
    "docker.io/temporalio/",
    "docker.io/otel/",
    "docker.io/library/python@",
    "ghcr.io/synthetic/",
    "ghcr.io/synthetic-qe/",
)

SIGNATURE_PREFIXES: tuple[str, ...] = ("sigstore://", "cosign://", "hmac://")


@dataclass(frozen=True)
class ImageVerificationResult:
    """Outcome of verifying one pinned image and its provenance reference."""

    image: str
    digest: str
    signature_ref: str
    mode: str


def verify_image_pin(
    image: str,
    signature_ref: str | None,
    *,
    approved_prefixes: tuple[str, ...] = APPROVED_IMAGE_PREFIXES,
) -> ImageVerificationResult:
    """Verify digest pinning, approved builder provenance, and signature binding.

    Args:
        image: Candidate container image reference.
        signature_ref: Signature or provenance reference (``sigstore://``, etc.).
        approved_prefixes: Approved registry/repository prefixes.

    Returns:
        Verified image digest and signature metadata.

    Raises:
        ImageVerificationError: If the image is unpinned, from an unapproved
            builder, or lacks a valid signature reference.
    """
    if not PINNED_IMAGE_RE.match(image):
        msg = "runtime image must be digest-pinned (@sha256:<64 lowercase hex>)"
        raise ImageVerificationError(msg)
    repository, _, digest = image.partition("@")
    if not any(image.startswith(prefix) for prefix in approved_prefixes):
        msg = f"image repository is outside approved builder provenance: {repository}"
        raise ImageVerificationError(msg)
    if not signature_ref or not signature_ref.startswith(SIGNATURE_PREFIXES):
        msg = f"missing approved signature_ref for {repository}"
        raise ImageVerificationError(msg)
    if "placeholder" in signature_ref.lower() or "todo" in signature_ref.lower():
        msg = f"placeholder signature_ref rejected for {repository}"
        raise ImageVerificationError(msg)
    return ImageVerificationResult(
        image=image,
        digest=digest,
        signature_ref=signature_ref,
        mode="offline-policy",
    )
