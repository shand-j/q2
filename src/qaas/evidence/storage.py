"""Artifact object storage backends: local filesystem and S3-compatible (Railway).

All backends enforce instance/key confinement, streaming SHA-256 verification,
bounded reads, and safe download URL generation.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import tempfile
from collections.abc import AsyncIterator, Mapping
from contextlib import suppress
from pathlib import Path, PurePosixPath
from typing import Any, Protocol, cast, runtime_checkable

import anyio.to_thread
import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from qaas.evidence.errors import (
    ArtifactTooLargeError,
    DigestMismatchError,
    EvidenceError,
    EvidenceNotFoundError,
)
from qaas.evidence.safety import sanitize_filename

DEFAULT_CHUNK_SIZE = 64 * 1024
DEFAULT_MULTIPART_THRESHOLD = 8 * 1024 * 1024
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class BlobInfo(BaseModel):
    """Metadata returned after writing or inspecting an immutable object."""

    model_config = ConfigDict(extra="forbid")

    key: str
    uri: str
    size_bytes: int = Field(ge=0)
    digest: str
    media_type: str | None = None


def normalize_storage_key(key: str) -> str:
    """Validate a relative POSIX object key and reject traversal or unsafe segments."""
    if not key or "\\" in key or "\x00" in key or key.startswith("/"):
        msg = f"unsafe storage key: {key!r}"
        raise ValueError(msg)
    if any(part in ("", ".", "..") for part in key.split("/")):
        msg = f"unsafe storage key: {key!r}"
        raise ValueError(msg)
    path = PurePosixPath(key)
    if path.is_absolute():
        msg = f"unsafe storage key: {key!r}"
        raise ValueError(msg)
    for part in path.parts:
        if not _SAFE_SEGMENT_RE.match(part):
            msg = f"unsafe storage key segment: {part!r}"
            raise ValueError(msg)
    return path.as_posix()


@runtime_checkable
class ArtifactBlobStore(Protocol):
    """Backend-neutral asynchronous object store used by evidence services."""

    async def write_stream(
        self,
        key: str,
        chunks: AsyncIterator[bytes],
        *,
        max_bytes: int,
        expected_digest: str | None = None,
        media_type: str | None = None,
    ) -> BlobInfo:
        """Stream chunks to ``key`` enforcing size and optional SHA-256 digest."""
        ...

    async def put_bytes(
        self, key: str, data: bytes, *, media_type: str | None = None
    ) -> BlobInfo:
        """Store an in-memory payload atomically."""
        ...

    async def read_bytes(self, key: str, *, max_bytes: int | None = None) -> bytes:
        """Read an object, optionally bounded by ``max_bytes``."""
        ...

    def iter_bytes(
        self, key: str, *, offset: int = 0, chunk_size: int = DEFAULT_CHUNK_SIZE
    ) -> AsyncIterator[bytes]:
        """Yield object bytes starting at ``offset`` in bounded chunks."""
        ...

    async def head(self, key: str) -> BlobInfo | None:
        """Return object metadata or ``None`` when absent."""
        ...

    async def exists(self, key: str) -> bool:
        """Return whether an object exists at ``key``."""
        ...

    async def delete(self, key: str) -> bool:
        """Delete an object idempotently, returning True if it existed."""
        ...

    async def copy(self, source_key: str, destination_key: str) -> BlobInfo:
        """Server-side or streamed copy preserving bytes."""
        ...

    def uri_for(self, key: str) -> str:
        """Return the canonical immutable URI for ``key``."""
        ...

    def key_for_uri(self, uri: str) -> str:
        """Resolve a canonical URI produced by this backend back to its key."""
        ...

    def download_url(
        self,
        key: str,
        *,
        filename: str,
        media_type: str,
        disposition: str = "attachment",
        expires_seconds: int = 300,
    ) -> str:
        """Return a short-lived or backend-native download URL."""
        ...

    async def health(self) -> bool:
        """Check backend reachability."""
        ...


async def _aiter_bytes(
    data: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE
) -> AsyncIterator[bytes]:
    for index in range(0, len(data), chunk_size):
        yield data[index : index + chunk_size]


class LocalFilesystemBlobStore:
    """Confined local filesystem object store with atomic writes and ``0o600`` modes."""

    def __init__(self, root: Path | str, *, uri_scheme: str = "file") -> None:
        """Initialize the store rooted at ``root`` (created if missing)."""
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.uri_scheme = uri_scheme

    def _resolve(self, key: str) -> Path:
        normalized = normalize_storage_key(key)
        candidate = (self.root / normalized).resolve()
        if not candidate.is_relative_to(self.root) or candidate == self.root:
            msg = f"storage key escapes root: {key!r}"
            raise ValueError(msg)
        current = self.root
        for part in PurePosixPath(normalized).parts[:-1]:
            current = current / part
            if current.is_symlink():
                msg = f"symlink directory not allowed in storage key: {key!r}"
                raise ValueError(msg)
        if candidate.is_symlink():
            msg = f"symlink object not allowed: {key!r}"
            raise ValueError(msg)
        return candidate

    async def write_stream(
        self,
        key: str,
        chunks: AsyncIterator[bytes],
        *,
        max_bytes: int,
        expected_digest: str | None = None,
        media_type: str | None = None,
    ) -> BlobInfo:
        """Stream to a temp file in the target directory, then atomically rename."""
        target = self._resolve(key)

        def _prepare() -> Path:
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, tmp_name = tempfile.mkstemp(prefix=".upload-", dir=target.parent)
            os.close(fd)
            tmp = Path(tmp_name)
            tmp.chmod(0o600)
            return tmp

        tmp_path = await anyio.to_thread.run_sync(_prepare)
        hasher = hashlib.sha256()
        total = 0
        try:
            with tmp_path.open("wb") as handle:
                async for chunk in chunks:
                    total += len(chunk)
                    if total > max_bytes:
                        msg = f"stream exceeds max_bytes={max_bytes}"
                        raise ArtifactTooLargeError(msg)
                    hasher.update(chunk)
                    await anyio.to_thread.run_sync(handle.write, chunk)
                await anyio.to_thread.run_sync(handle.flush)
            digest = f"sha256:{hasher.hexdigest()}"
            if expected_digest is not None and digest != expected_digest:
                msg = (
                    f"digest mismatch for {key}: "
                    f"expected {expected_digest}, got {digest}"
                )
                raise DigestMismatchError(msg)
            await anyio.to_thread.run_sync(os.replace, tmp_path, target)
        except BaseException:
            with suppress(FileNotFoundError):
                await anyio.to_thread.run_sync(tmp_path.unlink)
            raise
        return BlobInfo(
            key=normalize_storage_key(key),
            uri=self.uri_for(key),
            size_bytes=total,
            digest=digest,
            media_type=media_type,
        )

    async def put_bytes(
        self, key: str, data: bytes, *, media_type: str | None = None
    ) -> BlobInfo:
        """Store bytes atomically with a restrictive file mode."""
        return await self.write_stream(
            key,
            _aiter_bytes(data),
            max_bytes=max(len(data), 1),
            media_type=media_type,
        )

    async def read_bytes(self, key: str, *, max_bytes: int | None = None) -> bytes:
        """Read an object, raising ``ArtifactTooLargeError`` beyond ``max_bytes``."""
        path = self._resolve(key)

        def _read() -> bytes:
            if not path.is_file():
                raise EvidenceNotFoundError(f"object not found: {key}")
            size = path.stat().st_size
            if max_bytes is not None and size > max_bytes:
                msg = f"object {key} size {size} exceeds max_bytes={max_bytes}"
                raise ArtifactTooLargeError(msg)
            with path.open("rb") as handle:
                data = handle.read(max_bytes + 1 if max_bytes is not None else -1)
            if max_bytes is not None and len(data) > max_bytes:
                msg = f"object {key} exceeds max_bytes={max_bytes}"
                raise ArtifactTooLargeError(msg)
            return data

        return await anyio.to_thread.run_sync(_read)

    async def _iter_file(
        self, path: Path, offset: int, chunk_size: int
    ) -> AsyncIterator[bytes]:
        def _open() -> Any:
            if not path.is_file():
                raise EvidenceNotFoundError(f"object not found: {path.name}")
            handle = path.open("rb")
            handle.seek(offset)
            return handle

        handle = await anyio.to_thread.run_sync(_open)
        try:
            while True:
                chunk = await anyio.to_thread.run_sync(handle.read, chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            await anyio.to_thread.run_sync(handle.close)

    def iter_bytes(
        self, key: str, *, offset: int = 0, chunk_size: int = DEFAULT_CHUNK_SIZE
    ) -> AsyncIterator[bytes]:
        """Yield file chunks from ``offset`` without loading the file into memory."""
        if offset < 0 or chunk_size <= 0:
            msg = "offset must be >= 0 and chunk_size > 0"
            raise ValueError(msg)
        return self._iter_file(self._resolve(key), offset, chunk_size)

    async def head(self, key: str) -> BlobInfo | None:
        """Return size and streaming SHA-256 for an existing file."""
        path = self._resolve(key)
        if not await anyio.to_thread.run_sync(path.is_file):
            return None
        hasher = hashlib.sha256()
        size = 0
        async for chunk in self.iter_bytes(key):
            hasher.update(chunk)
            size += len(chunk)
        return BlobInfo(
            key=normalize_storage_key(key),
            uri=self.uri_for(key),
            size_bytes=size,
            digest=f"sha256:{hasher.hexdigest()}",
        )

    async def exists(self, key: str) -> bool:
        """Return whether a regular file exists at ``key``."""
        return await anyio.to_thread.run_sync(self._resolve(key).is_file)

    async def delete(self, key: str) -> bool:
        """Delete a file idempotently."""
        path = self._resolve(key)
        try:
            await anyio.to_thread.run_sync(path.unlink)
        except FileNotFoundError:
            return False
        return True

    async def copy(self, source_key: str, destination_key: str) -> BlobInfo:
        """Copy via streaming write so destination is verified and atomic."""
        info = await self.head(source_key)
        if info is None:
            raise EvidenceNotFoundError(f"object not found: {source_key}")
        return await self.write_stream(
            destination_key,
            self.iter_bytes(source_key),
            max_bytes=max(info.size_bytes, 1),
            expected_digest=info.digest,
        )

    def uri_for(self, key: str) -> str:
        """Return ``<scheme>://<absolute-path>`` for ``key``."""
        path = self._resolve(key)
        if self.uri_scheme == "file":
            return path.as_uri()
        return f"{self.uri_scheme}://{path.as_posix().lstrip('/')}"

    def key_for_uri(self, uri: str) -> str:
        """Resolve a URI produced by :meth:`uri_for` back to a confined key."""
        prefix = f"{self.uri_scheme}://"
        if not uri.startswith(prefix):
            msg = f"unsupported URI for local store: {uri!r}"
            raise ValueError(msg)
        raw_path = Path(uri[len(prefix) :]).resolve()
        if not raw_path.is_relative_to(self.root):
            msg = f"URI outside local store root: {uri!r}"
            raise ValueError(msg)
        return normalize_storage_key(raw_path.relative_to(self.root).as_posix())

    def download_url(
        self,
        key: str,
        *,
        filename: str,
        media_type: str,
        disposition: str = "attachment",
        expires_seconds: int = 300,
    ) -> str:
        """Return the local object URI (served through the separate artifact origin)."""
        return self.uri_for(key)

    async def health(self) -> bool:
        """Verify the root directory exists and is writable."""
        return await anyio.to_thread.run_sync(
            lambda: self.root.is_dir() and os.access(self.root, os.W_OK)
        )


class S3StorageConfig(BaseModel):
    """Configuration for an instance-local Railway S3-compatible bucket."""

    model_config = ConfigDict(extra="forbid")

    bucket: str = Field(min_length=1)
    endpoint_url: str | None = None
    region: str = "us-east-1"
    access_key_id: SecretStr | None = Field(default=None, repr=False)
    secret_access_key: SecretStr | None = Field(default=None, repr=False)
    session_token: SecretStr | None = Field(default=None, repr=False)
    path_style: bool = True
    prefix: str = "evidence"
    use_ssl: bool = True
    server_side_encryption: str | None = None
    connect_timeout: int = Field(default=10, ge=1)
    read_timeout: int = Field(default=60, ge=1)
    multipart_threshold_bytes: int = Field(default=DEFAULT_MULTIPART_THRESHOLD, ge=1024)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> S3StorageConfig:
        """Build config from Railway bucket / standard S3 environment variables."""
        source = os.environ if env is None else env
        bucket = (
            source.get("RAILWAY_BUCKET_NAME")
            or source.get("S3_BUCKET")
            or source.get("AWS_S3_BUCKET")
        )
        if not bucket:
            msg = "RAILWAY_BUCKET_NAME or S3_BUCKET is required"
            raise ValueError(msg)
        endpoint = (
            source.get("RAILWAY_BUCKET_ENDPOINT")
            or source.get("S3_ENDPOINT_URL")
            or source.get("AWS_ENDPOINT_URL")
        )
        region = (
            source.get("RAILWAY_BUCKET_REGION")
            or source.get("AWS_DEFAULT_REGION")
            or source.get("AWS_REGION")
            or "us-east-1"
        )
        access_key = source.get("RAILWAY_BUCKET_ACCESS_KEY_ID") or source.get(
            "AWS_ACCESS_KEY_ID"
        )
        secret_key = source.get("RAILWAY_BUCKET_SECRET_ACCESS_KEY") or source.get(
            "AWS_SECRET_ACCESS_KEY"
        )
        session_token = source.get("AWS_SESSION_TOKEN")
        path_style = source.get("S3_PATH_STYLE", "true").strip().lower() not in {
            "0",
            "false",
            "no",
        }
        prefix = source.get("S3_PREFIX", "evidence").strip("/") or "evidence"
        return cls(
            bucket=bucket,
            endpoint_url=endpoint,
            region=region,
            access_key_id=SecretStr(access_key) if access_key else None,
            secret_access_key=SecretStr(secret_key) if secret_key else None,
            session_token=SecretStr(session_token) if session_token else None,
            path_style=path_style,
            prefix=prefix,
        )


class S3BlobStore:
    """S3-compatible object store using ``boto3`` with path-style endpoint support."""

    def __init__(self, config: S3StorageConfig, *, client: Any | None = None) -> None:
        """Initialize the S3 backend with an optional injected boto3 client."""
        self.config = config
        self._prefix = normalize_storage_key(config.prefix) if config.prefix else ""
        self._client = client or self._build_client(config)

    @staticmethod
    def _build_client(config: S3StorageConfig) -> Any:
        addressing = "path" if config.path_style else "virtual"
        boto_config = Config(
            s3=cast("Any", {"addressing_style": addressing}),
            signature_version="s3v4",
            connect_timeout=config.connect_timeout,
            read_timeout=config.read_timeout,
            retries={"max_attempts": 3, "mode": "standard"},
        )
        return boto3.client(
            "s3",
            endpoint_url=config.endpoint_url,
            region_name=config.region,
            aws_access_key_id=(
                config.access_key_id.get_secret_value()
                if config.access_key_id
                else None
            ),
            aws_secret_access_key=(
                config.secret_access_key.get_secret_value()
                if config.secret_access_key
                else None
            ),
            aws_session_token=(
                config.session_token.get_secret_value()
                if config.session_token
                else None
            ),
            use_ssl=config.use_ssl,
            config=boto_config,
        )

    @property
    def client(self) -> Any:
        """Expose the underlying boto3 S3 client for multipart/session operations."""
        return self._client

    def full_key(self, key: str) -> str:
        """Prepend the configured instance prefix to a validated relative key."""
        normalized = normalize_storage_key(key)
        return f"{self._prefix}/{normalized}" if self._prefix else normalized

    def _put_extra(self, media_type: str | None, digest_hex: str) -> dict[str, Any]:
        extra: dict[str, Any] = {
            "Metadata": {"sha256": digest_hex},
        }
        if media_type:
            extra["ContentType"] = media_type
        if self.config.server_side_encryption:
            extra["ServerSideEncryption"] = self.config.server_side_encryption
        return extra

    async def write_stream(
        self,
        key: str,
        chunks: AsyncIterator[bytes],
        *,
        max_bytes: int,
        expected_digest: str | None = None,
        media_type: str | None = None,
    ) -> BlobInfo:
        """Upload via ``put_object`` or multipart upload, verifying SHA-256."""
        full_key = self.full_key(key)
        if max_bytes <= self.config.multipart_threshold_bytes:
            chunks_list: list[bytes] = []
            total = 0
            hasher = hashlib.sha256()
            async for chunk in chunks:
                total += len(chunk)
                if total > max_bytes:
                    msg = f"stream exceeds max_bytes={max_bytes}"
                    raise ArtifactTooLargeError(msg)
                hasher.update(chunk)
                chunks_list.append(chunk)
            digest_hex = hasher.hexdigest()
            digest = f"sha256:{digest_hex}"
            if expected_digest is not None and digest != expected_digest:
                msg = (
                    f"digest mismatch for {key}: "
                    f"expected {expected_digest}, got {digest}"
                )
                raise DigestMismatchError(msg)
            payload = b"".join(chunks_list)
            checksum_b64 = base64.b64encode(bytes.fromhex(digest_hex)).decode("ascii")
            extra = self._put_extra(media_type, digest_hex)
            await anyio.to_thread.run_sync(
                lambda: self._client.put_object(
                    Bucket=self.config.bucket,
                    Key=full_key,
                    Body=payload,
                    ChecksumSHA256=checksum_b64,
                    **extra,
                )
            )
            return BlobInfo(
                key=normalize_storage_key(key),
                uri=self.uri_for(key),
                size_bytes=total,
                digest=digest,
                media_type=media_type,
            )

        multipart_extra: dict[str, Any] = {}
        if media_type:
            multipart_extra["ContentType"] = media_type
        if self.config.server_side_encryption:
            multipart_extra["ServerSideEncryption"] = self.config.server_side_encryption
        created = await anyio.to_thread.run_sync(
            lambda: self._client.create_multipart_upload(
                Bucket=self.config.bucket,
                Key=full_key,
                ChecksumAlgorithm="SHA256",
                **multipart_extra,
            )
        )
        upload_id = str(created["UploadId"])
        parts: list[dict[str, Any]] = []
        hasher = hashlib.sha256()
        total = 0
        buffer = bytearray()
        part_number = 1
        try:
            async for chunk in chunks:
                total += len(chunk)
                if total > max_bytes:
                    msg = f"stream exceeds max_bytes={max_bytes}"
                    raise ArtifactTooLargeError(msg)
                hasher.update(chunk)
                buffer.extend(chunk)
                while len(buffer) >= self.config.multipart_threshold_bytes:
                    part_bytes = bytes(buffer[: self.config.multipart_threshold_bytes])
                    del buffer[: self.config.multipart_threshold_bytes]
                    etag = await self._upload_part(
                        full_key, upload_id, part_number, part_bytes
                    )
                    parts.append({"PartNumber": part_number, "ETag": etag})
                    part_number += 1
            if buffer or not parts:
                etag = await self._upload_part(
                    full_key, upload_id, part_number, bytes(buffer)
                )
                parts.append({"PartNumber": part_number, "ETag": etag})
            digest_hex = hasher.hexdigest()
            digest = f"sha256:{digest_hex}"
            if expected_digest is not None and digest != expected_digest:
                msg = (
                    f"digest mismatch for {key}: "
                    f"expected {expected_digest}, got {digest}"
                )
                raise DigestMismatchError(msg)
            await anyio.to_thread.run_sync(
                lambda: self._client.complete_multipart_upload(
                    Bucket=self.config.bucket,
                    Key=full_key,
                    UploadId=upload_id,
                    MultipartUpload={"Parts": parts},
                )
            )
        except BaseException:
            with suppress(BotoCoreError, ClientError):
                await anyio.to_thread.run_sync(
                    lambda: self._client.abort_multipart_upload(
                        Bucket=self.config.bucket, Key=full_key, UploadId=upload_id
                    )
                )
            raise
        return BlobInfo(
            key=normalize_storage_key(key),
            uri=self.uri_for(key),
            size_bytes=total,
            digest=f"sha256:{hasher.hexdigest()}",
            media_type=media_type,
        )

    async def _upload_part(
        self, full_key: str, upload_id: str, part_number: int, data: bytes
    ) -> str:
        checksum_b64 = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
        response = await anyio.to_thread.run_sync(
            lambda: self._client.upload_part(
                Bucket=self.config.bucket,
                Key=full_key,
                UploadId=upload_id,
                PartNumber=part_number,
                Body=data,
                ChecksumSHA256=checksum_b64,
            )
        )
        return str(response["ETag"])

    async def put_bytes(
        self, key: str, data: bytes, *, media_type: str | None = None
    ) -> BlobInfo:
        """Store bytes via ``put_object`` or multipart according to threshold."""
        return await self.write_stream(
            key,
            _aiter_bytes(data),
            max_bytes=max(len(data), 1),
            media_type=media_type,
        )

    async def read_bytes(self, key: str, *, max_bytes: int | None = None) -> bytes:
        """Read an S3 object, bounding transfer when ``max_bytes`` is set."""
        info = await self.head(key)
        if info is None:
            raise EvidenceNotFoundError(f"object not found: {key}")
        if max_bytes is not None and info.size_bytes > max_bytes:
            msg = f"object {key} size {info.size_bytes} exceeds max_bytes={max_bytes}"
            raise ArtifactTooLargeError(msg)
        chunks = [
            chunk
            async for chunk in self.iter_bytes(
                key, offset=0, chunk_size=DEFAULT_CHUNK_SIZE
            )
        ]
        data = b"".join(chunks)
        if max_bytes is not None and len(data) > max_bytes:
            msg = f"object {key} exceeds max_bytes={max_bytes}"
            raise ArtifactTooLargeError(msg)
        return data

    async def _iter_s3(
        self, full_key: str, offset: int, chunk_size: int
    ) -> AsyncIterator[bytes]:
        kwargs: dict[str, Any] = {"Bucket": self.config.bucket, "Key": full_key}
        if offset > 0:
            kwargs["Range"] = f"bytes={offset}-"
        try:
            response = await anyio.to_thread.run_sync(
                lambda: self._client.get_object(**kwargs)
            )
        except ClientError as exc:
            if _is_not_found(exc):
                raise EvidenceNotFoundError(f"object not found: {full_key}") from exc
            raise
        body = response["Body"]
        try:
            while True:
                chunk = await anyio.to_thread.run_sync(body.read, chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            await anyio.to_thread.run_sync(body.close)

    def iter_bytes(
        self, key: str, *, offset: int = 0, chunk_size: int = DEFAULT_CHUNK_SIZE
    ) -> AsyncIterator[bytes]:
        """Stream S3 object bytes starting at ``offset`` using HTTP Range."""
        if offset < 0 or chunk_size <= 0:
            msg = "offset must be >= 0 and chunk_size > 0"
            raise ValueError(msg)
        return self._iter_s3(self.full_key(key), offset, chunk_size)

    async def head(self, key: str) -> BlobInfo | None:
        """Return S3 metadata; ``digest`` is empty unless full-object SHA-256 is known.

        Multipart composite ``ChecksumSHA256`` values are checksums of part
        checksums and are never reported as the object's SHA-256. Callers
        requiring integrity verification stream bytes (``iter_bytes``).
        """
        full_key = self.full_key(key)
        try:
            response = await anyio.to_thread.run_sync(
                lambda: self._client.head_object(
                    Bucket=self.config.bucket, Key=full_key
                )
            )
        except ClientError as exc:
            if _is_not_found(exc):
                return None
            raise
        metadata = response.get("Metadata") or {}
        digest_hex = metadata.get("sha256")
        if not digest_hex and response.get("ChecksumType") == "FULL_OBJECT":
            checksum = response.get("ChecksumSHA256")
            if checksum:
                with suppress(binascii.Error, ValueError):
                    digest_hex = base64.b64decode(checksum).hex()
        digest = f"sha256:{digest_hex}" if digest_hex else ""
        return BlobInfo(
            key=normalize_storage_key(key),
            uri=self.uri_for(key),
            size_bytes=int(response["ContentLength"]),
            digest=digest,
            media_type=response.get("ContentType"),
        )

    async def exists(self, key: str) -> bool:
        """Return whether the S3 object exists."""
        return await self.head(key) is not None

    async def delete(self, key: str) -> bool:
        """Delete an S3 object idempotently."""
        existed = await self.exists(key)
        await anyio.to_thread.run_sync(
            lambda: self._client.delete_object(
                Bucket=self.config.bucket, Key=self.full_key(key)
            )
        )
        return existed

    async def copy(self, source_key: str, destination_key: str) -> BlobInfo:
        """Copy an object via S3 ``copy_object`` and verify destination metadata."""
        info = await self.head(source_key)
        if info is None:
            raise EvidenceNotFoundError(f"object not found: {source_key}")
        source = f"/{self.config.bucket}/{self.full_key(source_key)}"
        await anyio.to_thread.run_sync(
            lambda: self._client.copy_object(
                Bucket=self.config.bucket,
                Key=self.full_key(destination_key),
                CopySource=source,
                MetadataDirective="COPY",
            )
        )
        copied = await self.head(destination_key)
        if copied is None:
            raise EvidenceError(f"copy verification failed for {destination_key}")
        return copied

    def uri_for(self, key: str) -> str:
        """Return ``s3://<bucket>/<prefixed-key>``."""
        return f"s3://{self.config.bucket}/{self.full_key(key)}"

    def key_for_uri(self, uri: str) -> str:
        """Resolve an ``s3://`` URI in this bucket back to a relative key."""
        prefix = f"s3://{self.config.bucket}/"
        if not uri.startswith(prefix):
            msg = f"URI does not belong to bucket {self.config.bucket}: {uri!r}"
            raise ValueError(msg)
        full = normalize_storage_key(uri[len(prefix) :])
        if self._prefix:
            head = f"{self._prefix}/"
            if not full.startswith(head):
                msg = f"URI outside configured prefix: {uri!r}"
                raise ValueError(msg)
            full = full[len(head) :]
        return normalize_storage_key(full)

    def download_url(
        self,
        key: str,
        *,
        filename: str,
        media_type: str,
        disposition: str = "attachment",
        expires_seconds: int = 300,
    ) -> str:
        """Generate a short-lived presigned GET URL with safe response headers."""
        safe_disposition = (
            disposition if disposition in {"inline", "attachment"} else "attachment"
        )
        safe_name = sanitize_filename(filename)
        safe_media_type = (
            re.sub(r"[^A-Za-z0-9.+/_-]", "", media_type.split(";", 1)[0])
            or "application/octet-stream"
        )
        return str(
            self._client.generate_presigned_url(
                "get_object",
                Params={
                    "Bucket": self.config.bucket,
                    "Key": self.full_key(key),
                    "ResponseContentDisposition": (
                        f'{safe_disposition}; filename="{safe_name}"'
                    ),
                    "ResponseContentType": safe_media_type,
                },
                ExpiresIn=expires_seconds,
            )
        )

    async def health(self) -> bool:
        """Check bucket reachability via ``head_bucket``."""
        try:
            await anyio.to_thread.run_sync(
                lambda: self._client.head_bucket(Bucket=self.config.bucket)
            )
        except (BotoCoreError, ClientError):
            return False
        return True


def _is_not_found(exc: ClientError) -> bool:
    error = exc.response.get("Error", {})
    code = str(error.get("Code", ""))
    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return code in {"NoSuchKey", "NotFound", "404"} or status == 404


__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "ArtifactBlobStore",
    "BlobInfo",
    "LocalFilesystemBlobStore",
    "S3BlobStore",
    "S3StorageConfig",
    "normalize_storage_key",
]
