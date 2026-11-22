"""Skill package contract. Schemas and locks fail closed. This module does not run skill code."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, NoReturn, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from pydantic_core import PydanticCustomError

from edi.domain.canonical import seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import Digest, SkillId, Version
from edi.domain.models import SkillManifest

_KINDS = frozenset({"object", "array", "string", "integer", "boolean", "null"})
_OBJECT_KEYS = frozenset(
    {"type", "enum", "properties", "required", "additionalProperties"}
)
_ARRAY_KEYS = frozenset({"type", "enum", "items"})
_SCALAR_KEYS = frozenset({"type", "enum"})


class LockedPackage(BaseModel):
    """One reviewed distribution. The version is exact."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"[A-Za-z_][A-Za-z0-9_]*")
    version: str = Field(pattern=r"[A-Za-z0-9][A-Za-z0-9._+-]*")


class DependencyLock(BaseModel):
    """Packages the skill may import, bound to one image digest."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    skill_id: SkillId
    version: Version
    image_digest: Digest
    packages: list[LockedPackage]

    @model_validator(mode="after")
    def names_are_unique(self) -> Self:
        names = [item.name for item in self.packages]
        if len(names) != len(set(names)):
            raise PydanticCustomError(
                "invalid_permission", "locked package is duplicated"
            )
        return self


class ReviewedImage(BaseModel):
    """Host-selected image. A skill lock cannot choose a different digest."""

    model_config = ConfigDict(extra="forbid")

    image_digest: Digest
    packages: list[LockedPackage] = Field(default_factory=list)

    @model_validator(mode="after")
    def names_are_unique(self) -> Self:
        names = [item.name for item in self.packages]
        if len(names) != len(set(names)):
            raise PydanticCustomError(
                "invalid_permission", "reviewed package is duplicated"
            )
        return self


@dataclass(frozen=True)
class CompiledSchema:
    """Closed JSON Schema subset. Unknown keywords are rejected at compile time."""

    kind: Literal["object", "array", "string", "integer", "boolean", "null"]
    properties: tuple[tuple[str, CompiledSchema], ...] = ()
    required: tuple[str, ...] = ()
    items: CompiledSchema | None = None
    enum: tuple[object, ...] | None = None


@dataclass(frozen=True)
class PackageContract:
    """Manifest, schemas, and lock for one package. It holds no callable."""

    manifest: SkillManifest
    lock: DependencyLock
    input_schema: CompiledSchema
    output_schema: CompiledSchema
    input_schema_digest: str
    output_schema_digest: str
    entrypoint_member: str
    entrypoint_function: str


def assemble_contract(members: Mapping[str, bytes]) -> PackageContract:
    """Load the manifest, both schemas, and the lock from package members."""
    manifest = _model(
        SkillManifest, _object(members, "manifest.json", "manifest"), "manifest"
    )
    lock = _model(
        DependencyLock,
        _object(members, "dependencies.lock", "dependency lock"),
        "dependency lock",
    )
    if lock.skill_id != manifest.skill_id or lock.version != manifest.version:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "lock identity does not match the manifest",
        )
    member, function = _entrypoint(manifest.entrypoint)
    if member not in members:
        raise DomainError(
            DomainErrorCode.invalid_permission, "entrypoint module is absent"
        )
    input_schema, input_digest = _schema(members, manifest.input_schema, "input schema")
    output_schema, output_digest = _schema(
        members, manifest.output_schema, "output schema"
    )
    return PackageContract(
        manifest=manifest,
        lock=lock,
        input_schema=input_schema,
        output_schema=output_schema,
        input_schema_digest=input_digest,
        output_schema_digest=output_digest,
        entrypoint_member=member,
        entrypoint_function=function,
    )


def compile_schema(document: object) -> CompiledSchema:
    """Compile one schema object. A keyword outside the closed subset is rejected."""
    if not isinstance(document, dict):
        raise DomainError(DomainErrorCode.invalid_permission, "schema is not an object")
    kind = document.get("type")
    if not isinstance(kind, str) or kind not in _KINDS:
        raise DomainError(
            DomainErrorCode.invalid_permission, "schema type is not allowed"
        )
    allowed = (
        _OBJECT_KEYS
        if kind == "object"
        else _ARRAY_KEYS
        if kind == "array"
        else _SCALAR_KEYS
    )
    if any(key not in allowed for key in document):
        raise DomainError(
            DomainErrorCode.invalid_permission, "schema keyword is not allowed"
        )
    enum = _enum(document)
    if kind == "object":
        return _object_schema(document, enum)
    if kind == "array":
        items = document.get("items")
        if "items" not in document:
            raise DomainError(
                DomainErrorCode.invalid_permission, "array schema omits items"
            )
        return CompiledSchema(kind="array", items=compile_schema(items), enum=enum)
    return CompiledSchema(kind=_scalar_kind(kind), enum=enum)


def validate_instance(schema: CompiledSchema, instance: object) -> None:
    """Reject an instance that misses the compiled schema."""
    if schema.enum is not None and not any(
        _same(instance, item) for item in schema.enum
    ):
        _refuse("value is outside the schema enum")
    if schema.kind == "object":
        _object_instance(schema, instance)
        return
    if schema.kind == "array":
        _array_instance(schema, instance)
        return
    if not _scalar(schema.kind, instance):
        _refuse(f"value is not a {schema.kind}")


def _schema(
    members: Mapping[str, bytes], path: str, label: str
) -> tuple[CompiledSchema, str]:
    document = _object(members, path, label)
    compiled = compile_schema(document)
    try:
        _encoded, digest = seal(document)
    except TypeError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission, "schema is not canonical json"
        ) from exc
    return compiled, digest


def _object_schema(
    document: Mapping[str, object], enum: tuple[object, ...] | None
) -> CompiledSchema:
    if document.get("additionalProperties") is not False:
        _refuse("object schema must refuse additional properties")
    properties = document.get("properties")
    required = document.get("required")
    if not isinstance(properties, dict) or not isinstance(required, list):
        _refuse("object schema omits properties or required")
    compiled: list[tuple[str, CompiledSchema]] = []
    for key, value in properties.items():
        if not isinstance(key, str) or key == "":
            _refuse("schema property name is empty")
        compiled.append((key, compile_schema(value)))
    names = tuple(key for key, _schema in compiled)
    if len(names) != len(set(names)):
        _refuse("schema property is duplicated")
    required_names: list[str] = []
    for item in required:
        if not isinstance(item, str) or item not in names:
            _refuse("schema required field is not a property")
        required_names.append(item)
    if len(required_names) != len(set(required_names)):
        _refuse("schema required field is duplicated")
    return CompiledSchema(
        kind="object",
        properties=tuple(compiled),
        required=tuple(required_names),
        enum=enum,
    )


def _object_instance(schema: CompiledSchema, instance: object) -> None:
    if not isinstance(instance, dict):
        _refuse("value is not an object")
    allowed = {key for key, _schema in schema.properties}
    if any(not isinstance(key, str) or key not in allowed for key in instance):
        _refuse("value has an unknown field")
    for key in schema.required:
        if key not in instance:
            _refuse("value omits a required field")
    lookup = dict(schema.properties)
    for key, value in instance.items():
        validate_instance(lookup[str(key)], value)


def _array_instance(schema: CompiledSchema, instance: object) -> None:
    if not isinstance(instance, list):
        _refuse("value is not an array")
    item_schema = schema.items
    if item_schema is None:
        _refuse("array schema omits items")
    for item in instance:
        validate_instance(item_schema, item)


def _enum(document: Mapping[str, object]) -> tuple[object, ...] | None:
    if "enum" not in document:
        return None
    listed = document["enum"]
    if not isinstance(listed, list) or listed == []:
        _refuse("schema enum is empty")
    return tuple(listed)


def _scalar(kind: str, instance: object) -> bool:
    if kind == "null":
        return instance is None
    if kind == "boolean":
        return isinstance(instance, bool)
    if kind == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    return isinstance(instance, str)


def _scalar_kind(kind: str) -> Literal["string", "integer", "boolean", "null"]:
    if kind == "string":
        return "string"
    if kind == "integer":
        return "integer"
    if kind == "boolean":
        return "boolean"
    if kind == "null":
        return "null"
    _refuse("schema type is not allowed")


def _entrypoint(entrypoint: str) -> tuple[str, str]:
    module, function = entrypoint.split(":", 1)
    return f"{module}.py", function


def _object(members: Mapping[str, bytes], path: str, label: str) -> dict[str, object]:
    try:
        payload = members[path]
    except KeyError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission, f"{label} is absent"
        ) from exc
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission, f"{label} is not json"
        ) from exc
    if not isinstance(parsed, dict):
        raise DomainError(
            DomainErrorCode.invalid_permission, f"{label} is not an object"
        )
    return {str(key): value for key, value in parsed.items()}


def _model[ModelT: BaseModel](
    model: type[ModelT], payload: object, label: str
) -> ModelT:
    try:
        return model.model_validate(payload)
    except ValidationError as exc:
        raise _from_validation(exc, label) from exc


def _from_validation(exc: ValidationError, label: str) -> DomainError:
    for error in exc.errors():
        kind = error["type"]
        if kind == "extra_forbidden":
            return DomainError(
                DomainErrorCode.unknown_privileged_operation,
                "privileged field is not allowed",
            )
        try:
            code = DomainErrorCode(kind)
        except ValueError:
            continue
        return DomainError(code, f"{label} is invalid")
    return DomainError(DomainErrorCode.invalid_permission, f"{label} is invalid")


def _same(left: object, right: object) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, dict) and isinstance(right, dict):
        if set(left) != set(right):
            return False
        return all(_same(left[key], right[key]) for key in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(
            _same(item, other) for item, other in zip(left, right, strict=True)
        )
    return left == right


def _refuse(message: str) -> NoReturn:
    raise DomainError(DomainErrorCode.invalid_permission, message)
