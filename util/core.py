from collections import Counter
import os
import zipfile
from pathlib import Path
from typing import Iterable

from fastapi import HTTPException

from model import SourceCodeDetails


ZIP_LOCAL_FILE_MAGIC = b"PK\x03\x04"
ZIP_EMPTY_ARCHIVE_MAGIC = b"PK\x05\x06"
ZIP_SPANNED_ARCHIVE_MAGIC = b"PK\x07\x08"

LANGUAGE_BY_EXTENSION = {
	".py": "Python",
	".js": "JavaScript",
	".ts": "TypeScript",
	".tsx": "TypeScript",
	".jsx": "JavaScript",
	".java": "Java",
	".go": "Go",
	".rb": "Ruby",
	".php": "PHP",
	".rs": "Rust",
	".c": "C",
	".h": "C",
	".cpp": "C++",
	".hpp": "C++",
	".cs": "C#",
	".swift": "Swift",
	".kt": "Kotlin",
	".kts": "Kotlin",
	".scala": "Scala",
	".sh": "Shell",
	".sql": "SQL",
	".yaml": "YAML",
	".yml": "YAML",
	".json": "JSON",
	".xml": "XML",
	".html": "HTML",
	".css": "CSS",
	".md": "Markdown",
}


def get_required_env(name: str) -> str:
	value = os.getenv(name)
	if not value:
		raise RuntimeError(f"Missing required environment variable: {name}")
	return value


MAX_ZIP_ENTRIES = int(get_required_env("MAX_ZIP_ENTRIES"))
MAX_TOTAL_UNCOMPRESSED_BYTES = int(get_required_env("MAX_TOTAL_UNCOMPRESSED_BYTES"))
MAX_TOTAL_COMPRESSED_BYTES = int(get_required_env("MAX_TOTAL_COMPRESSED_BYTES"))
MAX_FILE_UNCOMPRESSED_BYTES = int(get_required_env("MAX_FILE_UNCOMPRESSED_BYTES"))
MAX_COMPRESSION_RATIO = float(get_required_env("MAX_COMPRESSION_RATIO"))


def get_validated_zip_filename(filename: str | None) -> str:
	"""Validate incoming filename and ensure it is a zip archive."""

	if not filename:
		raise HTTPException(status_code=400, detail="Missing filename")

	safe_filename = Path(filename).name
	if Path(safe_filename).suffix.lower() != ".zip":
		raise HTTPException(status_code=400, detail="Only .zip source archives are supported")

	return safe_filename


def validate_zip_magic_bytes(zip_path: Path) -> None:
	"""Ensure the uploaded file has a valid ZIP magic signature."""

	try:
		with open(zip_path, "rb") as zip_file:
			header = zip_file.read(4)
	except OSError:
		raise HTTPException(status_code=400, detail="Unable to read uploaded archive")

	if header not in {ZIP_LOCAL_FILE_MAGIC, ZIP_EMPTY_ARCHIVE_MAGIC, ZIP_SPANNED_ARCHIVE_MAGIC}:
		raise HTTPException(status_code=400, detail="Invalid zip magic bytes")


def validate_zip_members(zip_members: Iterable[str], extract_root: Path) -> None:
	"""Guard against zip-slip by verifying extracted paths stay in extract_root."""

	extract_root_resolved = extract_root.resolve()

	for member in zip_members:
		member_path = (extract_root / member).resolve()
		if extract_root_resolved not in member_path.parents and member_path != extract_root_resolved:
			raise HTTPException(status_code=400, detail="Invalid zip archive path")


def validate_zip_security(zip_ref: zipfile.ZipFile, extract_root: Path) -> None:
	"""Run archive-level security checks before extraction."""

	entries = zip_ref.infolist()
	if len(entries) > MAX_ZIP_ENTRIES:
		raise HTTPException(status_code=400, detail="Zip contains too many entries")

	validate_zip_members((entry.filename for entry in entries), extract_root)

	total_uncompressed = 0
	total_compressed = 0

	for entry in entries:
		# Block encrypted entries; they cannot be safely inspected.
		if entry.flag_bits & 0x1:
			raise HTTPException(status_code=400, detail="Encrypted zip entries are not supported")

		# Block symlinks in archive metadata to avoid path indirection attacks.
		unix_file_mode = (entry.external_attr >> 16) & 0o170000
		if unix_file_mode == 0o120000:
			raise HTTPException(status_code=400, detail="Symlink entries are not allowed in zip")

		if entry.file_size < 0 or entry.compress_size < 0:
			raise HTTPException(status_code=400, detail="Invalid zip entry size metadata")

		total_uncompressed += entry.file_size
		total_compressed += entry.compress_size

		if entry.file_size > MAX_FILE_UNCOMPRESSED_BYTES:
			raise HTTPException(status_code=400, detail="Zip entry exceeds allowed file size")

		if entry.compress_size > 0:
			compression_ratio = entry.file_size / entry.compress_size
			if compression_ratio > MAX_COMPRESSION_RATIO:
				raise HTTPException(status_code=400, detail="Suspicious compression ratio detected")

	if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
		raise HTTPException(status_code=400, detail="Zip expands beyond allowed size")

	if total_compressed > MAX_TOTAL_COMPRESSED_BYTES:
		raise HTTPException(status_code=400, detail="Zip compressed size exceeds limit")


def build_source_code_details(project_name: str, extract_root: Path) -> SourceCodeDetails:
	"""Compute source metadata from extracted files and return response model."""

	code_file_count = 0
	total_lines = 0
	language_counter: Counter[str] = Counter()

	for path in extract_root.rglob("*"):
		if not path.is_file():
			continue

		extension = path.suffix.lower()
		detected_language = LANGUAGE_BY_EXTENSION.get(extension)
		if not detected_language:
			continue

		code_file_count += 1
		language_counter[detected_language] += 1

		try:
			with open(path, "r", encoding="utf-8", errors="ignore") as source_file:
				total_lines += sum(1 for _ in source_file)
		except OSError:
			continue

	return SourceCodeDetails(
		project_name=project_name,
		source_root=str(extract_root),
		primary_languages=[lang for lang, _ in language_counter.most_common()],
		total_files=code_file_count,
		total_lines=total_lines,
	)
