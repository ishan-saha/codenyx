from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
	"""Normalized severity values for vulnerability findings."""

	unknown = "unknown"
	low = "low"
	medium = "medium"
	high = "high"
	critical = "critical"


class SourceCodeDetails(BaseModel):
	"""Metadata describing the source code being analyzed."""

	model_config = ConfigDict(extra="forbid")

	project_name: str = Field(..., description="Project or repository name")
	repository_url: str | None = Field(None, description="Repository URL if available")
	branch: str | None = Field(None, description="Branch name")
	commit_sha: str | None = Field(None, description="Commit hash used for scan")
	source_root: str | None = Field(None, description="Root path of uploaded/extracted source")
	primary_languages: list[str] = Field(default_factory=list, description="Detected primary languages")
	total_files: int | None = Field(None, ge=0, description="Number of analyzed files")
	total_lines: int | None = Field(None, ge=0, description="Estimated lines of code")


class SourceCodeLocation(BaseModel):
	"""Precise source-code location for a vulnerability finding."""

	model_config = ConfigDict(extra="forbid")

	file_path: str = Field(..., description="Path to affected file")
	start_line: int = Field(..., ge=1, description="1-based start line")
	end_line: int = Field(..., ge=1, description="1-based end line")
	start_column: int | None = Field(None, ge=1, description="1-based start column")
	end_column: int | None = Field(None, ge=1, description="1-based end column")
	code_snippet: str | None = Field(None, description="Optional vulnerable code snippet")


class Vulnerability(BaseModel):
	"""A vulnerability discovered in source code or a dependency."""

	model_config = ConfigDict(extra="forbid")

	vulnerability_id: str = Field(..., description="Rule id, CVE id, or scanner identifier")
	title: str = Field(..., description="Short vulnerability title")
	description: str | None = Field(None, description="Detailed description of the issue")
	severity: Severity = Field(default=Severity.unknown)
	cvss_score: float | None = Field(None, ge=0.0, le=10.0)
	cwe_ids: list[str] = Field(default_factory=list, description="Associated CWE identifiers")
	affected_package: str | None = Field(None, description="Package/component if dependency-related")
	fixed_in_version: str | None = Field(None, description="Remediated version if known")
	locations: list[SourceCodeLocation] = Field(default_factory=list)
	recommendation: str | None = Field(None, description="Suggested remediation")
	references: list[str] = Field(default_factory=list, description="Reference links or docs")


class CycloneDXHash(BaseModel):
	"""CycloneDX hash object for component integrity metadata."""

	model_config = ConfigDict(extra="forbid")

	alg: str = Field(..., description="Hash algorithm, e.g. SHA-256")
	content: str = Field(..., description="Hash value")


class CycloneDXLicense(BaseModel):
	"""CycloneDX license object."""

	model_config = ConfigDict(extra="forbid")

	id: str | None = Field(None, description="SPDX license id")
	name: str | None = Field(None, description="License name")
	url: str | None = Field(None, description="License URL")


class SBOMComponent(BaseModel):
	"""CycloneDX component object used in SBOM payloads."""

	model_config = ConfigDict(extra="forbid", populate_by_name=True)

	bom_ref: str | None = Field(None, alias="bom-ref", description="Unique component reference")
	type: str = Field(default="library", description="CycloneDX component type")
	name: str = Field(..., description="Component/package name")
	version: str | None = Field(None, description="Component version")
	purl: str | None = Field(None, description="Package URL")
	cpe: str | None = Field(None, description="Common Platform Enumeration")
	licenses: list[CycloneDXLicense] = Field(default_factory=list)
	supplier: str | None = Field(None, description="Supplier/author of component")
	hashes: list[CycloneDXHash] = Field(default_factory=list, description="Component hashes")
	scope: str | None = Field(None, description="CycloneDX scope, e.g. required or optional")


class SBOMDependency(BaseModel):
	"""CycloneDX dependency object."""

	model_config = ConfigDict(extra="forbid", populate_by_name=True)

	ref: str = Field(..., description="bom-ref of the component")
	depends_on: list[str] = Field(default_factory=list, alias="dependsOn", description="List of dependent bom-ref values")


class SBOM(BaseModel):
	"""Software Bill of Materials model."""

	model_config = ConfigDict(extra="forbid")

	format: str = Field(default="cyclonedx", description="SBOM format name")
	spec_version: str = Field(default="1.5", description="SBOM specification version")
	generated_at: datetime = Field(default_factory=datetime.utcnow)
	project_name: str = Field(..., description="Scanned project/application name")
	project_version: str | None = Field(None, description="Scanned project version")
	components: list[SBOMComponent] = Field(default_factory=list)
	dependencies: list[SBOMDependency] = Field(default_factory=list)


class ScanReport(BaseModel):
	"""Unified output containing SBOM and source-code vulnerabilities."""

	model_config = ConfigDict(extra="forbid")

	source_code: SourceCodeDetails | None = Field(None, description="Metadata about scanned source code")
	sbom: SBOM
	vulnerabilities: list[Vulnerability] = Field(default_factory=list)


