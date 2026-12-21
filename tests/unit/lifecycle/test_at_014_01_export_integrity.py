"""AT-014-01: export integrity and tamper detection."""

from __future__ import annotations

import pytest

from qaas.lifecycle.crypto import ExportEncryptionService, generate_export_key
from qaas.lifecycle.errors import EncryptionError, ExportIntegrityError
from qaas.lifecycle.models import ExportedClass
from qaas.lifecycle.sign import verify_manifest

pytestmark = pytest.mark.at("AT-014-01")


@pytest.mark.asyncio
async def test_export_manifest_accounts_for_all_object_classes(
    exporter, seeded_instance, instance_id, actor, approval_ref, signing_secret
):
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )

    classes = {obj.object_class for obj in manifest.objects}
    for cls in ExportedClass:
        assert cls in classes, f"missing object class {cls.value}"

    verify_manifest(manifest, signing_secret, manifest.signature)


@pytest.mark.asyncio
async def test_tampered_manifest_fails_signature_verification(
    exporter, seeded_instance, instance_id, actor, approval_ref, signing_secret
):
    manifest = await exporter.export_instance(
        instance_id, actor, approval_ref=approval_ref
    )
    tampered = manifest.model_copy(
        update={
            "objects": manifest.objects[:-1] if manifest.objects else manifest.objects
        }
    )

    with pytest.raises(ExportIntegrityError):
        verify_manifest(tampered, signing_secret, tampered.signature)


@pytest.mark.asyncio
async def test_encrypted_export_roundtrips_and_tamper_detects(
    exporter,
    restorer,
    seeded_instance,
    instance_id,
    actor,
    approval_ref,
    encryption_service,
):
    manifest = await exporter.export_instance(
        instance_id,
        actor,
        approval_ref=approval_ref,
        encryption_key_ref="secret://qaas/export-key-1",
    )

    assert manifest.encryption is not None
    decrypted = encryption_service.decrypt(manifest.encryption)
    assert b"manifest_id" in decrypted

    # Tamper with ciphertext should fail integrity check during restore prep
    bad_envelope = manifest.encryption.model_copy(
        update={"ciphertext": manifest.encryption.ciphertext[:-4] + "XXXX"}
    )
    bad_manifest = manifest.model_copy(update={"encryption": bad_envelope})
    with pytest.raises((EncryptionError, ValueError)):
        encryption_service.decrypt(bad_manifest.encryption)


@pytest.mark.asyncio
async def test_real_fernet_export_encryption_roundtrips_and_detects_tampering(
    exporter,
    restorer,
    seeded_instance,
    instance_id,
    actor,
    approval_ref,
    signing_secret,
):
    key_ref = "secret://qaas/real-export-key"
    real_service = ExportEncryptionService()
    real_service.register_key(key_ref, generate_export_key(key_ref))
    real_exporter = type(exporter)(
        exporter.ports,
        signing_secret_hex=signing_secret,
        encryption_service=real_service,
    )

    manifest = await real_exporter.export_instance(
        instance_id,
        actor,
        approval_ref=approval_ref,
        encryption_key_ref=key_ref,
    )

    assert manifest.encryption is not None
    assert manifest.encryption.algorithm == "fernet+aes256"
    decrypted = real_service.decrypt(manifest.encryption)
    roundtrip = type(manifest).model_validate_json(decrypted)
    assert roundtrip.manifest_id == manifest.manifest_id

    # Tamper with the authenticated ciphertext.
    bad_envelope = manifest.encryption.model_copy(
        update={"ciphertext": manifest.encryption.ciphertext[:-4] + "XXXX"}
    )
    with pytest.raises(EncryptionError):
        real_service.decrypt(bad_envelope)
