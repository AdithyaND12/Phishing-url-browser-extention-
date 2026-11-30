"""SQLAlchemy ORM data model for URLs, verdicts, lists, reports, and model versions."""

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class URLRecord(Base):
    """Canonicalized and raw URLs observed from feeds, top-sites lists, or API queries."""

    __tablename__ = "urls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    url: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    normalized_url: Mapped[str] = mapped_column(Text, index=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    label: Mapped[str] = mapped_column(String(32), index=True, default="unknown", nullable=False)
    source: Mapped[str] = mapped_column(String(64), default="unknown", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    verdicts: Mapped[list["Verdict"]] = relationship(back_populates="url_record", cascade="all, delete-orphan")
    list_entries: Mapped[list["ListEntry"]] = relationship(back_populates="url_record")
    reports: Mapped[list["Report"]] = relationship(back_populates="url_record", cascade="all, delete-orphan")


class ModelVersion(Base):
    """Registered ML model versions with artifact paths and evaluation metrics."""

    __tablename__ = "model_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(128), nullable=False)
    artifact_path: Mapped[str] = mapped_column(Text, nullable=False)
    metrics_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    verdicts: Mapped[list["Verdict"]] = relationship(back_populates="model_version")


class Verdict(Base):
    """Classification verdicts produced for URLs by a model version or list rule."""

    __tablename__ = "verdicts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    url_id: Mapped[int] = mapped_column(ForeignKey("urls.id"), index=True, nullable=False)
    model_version_id: Mapped[Optional[int]] = mapped_column(ForeignKey("model_versions.id"), nullable=True)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)  # phishing | benign | suspicious
    score: Mapped[float] = mapped_column(Float, nullable=False)
    decision_source: Mapped[str] = mapped_column(String(32), default="model", nullable=False)  # model | allowlist | blocklist
    explanation_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    url_record: Mapped["URLRecord"] = relationship(back_populates="verdicts")
    model_version: Mapped[Optional["ModelVersion"]] = relationship(back_populates="verdicts")


class ListEntry(Base):
    """Allowlist and blocklist entries (exact URLs or domains) from feeds or manual curation."""

    __tablename__ = "lists"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    url_id: Mapped[Optional[int]] = mapped_column(ForeignKey("urls.id"), nullable=True)
    list_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # allowlist | blocklist
    pattern: Mapped[str] = mapped_column(Text, index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    url_record: Mapped[Optional["URLRecord"]] = relationship(back_populates="list_entries")


class Report(Base):
    """User or analyst feedback reports for false positives / false negatives."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    url_id: Mapped[int] = mapped_column(ForeignKey("urls.id"), index=True, nullable=False)
    reported_label: Mapped[str] = mapped_column(String(32), nullable=False)  # phishing | benign
    reporter: Mapped[str] = mapped_column(String(128), default="anonymous", nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)  # open | reviewed | resolved
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    url_record: Mapped["URLRecord"] = relationship(back_populates="reports")

