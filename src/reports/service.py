import io
import re
import tempfile
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, aliased

from reportlab.lib.pagesizes import A4, landscape, letter
from pypdf import PdfReader, PdfWriter
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether,
)
from reportlab.graphics.shapes import Drawing, Path as RLPath
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as rl_canvas

from src.entities.models import (
    Case,
    CaseAssignment,
    Evidence,
    CustodyTransfer,
    VerificationHistory,
    CaseNote,
    Profile,
)
from src.audit.service import format_action_label, list_audit_logs, record_audit
from src.cases.service import get_case
from src.reports.schemas import BulkCaseReportRequest


_FONTS_DIR = Path(__file__).resolve().parent / "fonts"
_FONTS_REGISTERED = False

try:
    _PHT_TZ = ZoneInfo("Asia/Manila")
except ZoneInfoNotFoundError:
    _PHT_TZ = timezone(timedelta(hours=8))


def _format_pht(dt: datetime | None) -> str:
    """Convert a UTC (naive or aware) datetime to Philippine Time (UTC+08:00)."""
    if dt is None:
        return "—"
    utc_dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    local_dt = utc_dt.astimezone(_PHT_TZ)
    hour_12 = local_dt.hour % 12 or 12
    ampm = "AM" if local_dt.hour < 12 else "PM"
    return f"{local_dt.strftime('%b')} {local_dt.day}, {local_dt.year}, {hour_12}:{local_dt.strftime('%M')} {ampm}"


def _ensure_fonts() -> dict[str, str]:
    """Register ForensiTrack's Share Tech Mono, Space Grotesk, and JetBrains Mono TTFs."""
    global _FONTS_REGISTERED
    mapping = {
        "display": ("ShareTechMono", "ShareTechMono-Regular.ttf", "Courier"),
        "sans": ("SpaceGrotesk", "SpaceGrotesk-Regular.ttf", "Helvetica"),
        "sans_med": ("SpaceGrotesk-Medium", "SpaceGrotesk-Medium.ttf", "Helvetica-Bold"),
        "mono": ("JetBrainsMono", "JetBrainsMono-Regular.ttf", "Courier"),
        "mono_bold": ("JetBrainsMono-SemiBold", "JetBrainsMono-SemiBold.ttf", "Courier-Bold"),
    }
    resolved: dict[str, str] = {}
    for key, (name, filename, fallback) in mapping.items():
        ttf_path = _FONTS_DIR / filename
        if ttf_path.exists():
            if not _FONTS_REGISTERED:
                try:
                    pdfmetrics.registerFont(TTFont(name, str(ttf_path)))
                except Exception:
                    resolved[key] = fallback
                    continue
            resolved[key] = name
        else:
            resolved[key] = fallback
    _FONTS_REGISTERED = True
    return resolved


class _NumberedFooterCanvas(rl_canvas.Canvas):
    """Two-pass ReportLab canvas that draws a consistent footer with Page X of Y."""

    def __init__(self, *args, footer_meta: dict | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict] = []
        self._footer_meta = footer_meta or {}

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(total_pages)
            super().showPage()
        super().save()

    def _draw_footer(self, total_pages: int):
        page_size = self._footer_meta.get("page_size", letter)
        width, _ = page_size
        left_x = self._footer_meta.get("margin_x", 46)
        right_x = width - left_x
        sans_font = self._footer_meta.get("sans_font", "Helvetica")
        mono_font = self._footer_meta.get("mono_font", "Courier")
        self.saveState()
        self.setStrokeColor(colors.HexColor("#D4D4D4"))
        self.setLineWidth(0.75)
        self.line(left_x, 42, right_x, 42)

        self.setFillColor(colors.HexColor("#737373"))
        gen_time = self._footer_meta.get("generated_at", "")
        gen_by = self._footer_meta.get("generated_by", "System")

        # Draw left footer: "Generated: <pht_ts> PHT (UTC+08:00)  ·  By: <name>"
        self.setFont(sans_font, 7.6)
        prefix = "Generated: "
        self.drawString(left_x, 27, prefix)
        x_cur = left_x + self.stringWidth(prefix, sans_font, 7.6)
        self.setFont(mono_font, 7.3)
        ts_text = f"{gen_time} PHT (UTC+08:00)"
        self.drawString(x_cur, 27, ts_text)
        x_cur += self.stringWidth(ts_text, mono_font, 7.3)
        self.setFont(sans_font, 7.6)
        self.drawString(x_cur, 27, f"  ·  By: {gen_by}")

        self.drawRightString(
            right_x,
            27,
            f"ForensiTrack · Digital Evidence Management System  ·  Page {self._pageNumber} of {total_pages}",
        )
        self.restoreState()


def _brand_mark() -> Drawing:
    """Bare gold Shield + Fingerprint mark matching ui.tsx <Logo /> on white."""
    d = Drawing(28, 30)
    gold = colors.HexColor("#8A6D12")
    # Shield outline (matches lucide Shield viewBox 0..24 scaled cleanly)
    shield = RLPath(
        fillColor=None,
        strokeColor=gold,
        strokeWidth=1.45,
        strokeLineCap=1,
        strokeLineJoin=1,
    )
    shield.moveTo(14, 28)
    shield.lineTo(24.5, 24)
    shield.lineTo(24.5, 14.5)
    shield.curveTo(24.5, 7.5, 19.5, 3.6, 14, 2)
    shield.curveTo(8.5, 3.6, 3.5, 7.5, 3.5, 14.5)
    shield.lineTo(3.5, 24)
    shield.closePath()
    d.add(shield)

    # Embedded fingerprint whorls
    w1 = RLPath(fillColor=None, strokeColor=gold, strokeWidth=1.05, strokeLineCap=1)
    w1.moveTo(8.8, 16.5)
    w1.curveTo(8.8, 20.6, 19.2, 20.6, 19.2, 16.5)
    w1.curveTo(19.2, 12.2, 17.8, 9.0, 15.2, 7.4)
    d.add(w1)

    w2 = RLPath(fillColor=None, strokeColor=gold, strokeWidth=1.05, strokeLineCap=1)
    w2.moveTo(10.9, 15.8)
    w2.curveTo(10.9, 18.2, 17.1, 18.2, 17.1, 15.8)
    w2.curveTo(17.1, 12.8, 16.1, 10.6, 13.8, 9.2)
    d.add(w2)

    w3 = RLPath(fillColor=None, strokeColor=gold, strokeWidth=1.05, strokeLineCap=1)
    w3.moveTo(13.1, 15.2)
    w3.curveTo(13.1, 16.2, 14.9, 16.2, 14.9, 15.2)
    w3.curveTo(14.9, 13.5, 14.5, 11.8, 13.4, 10.6)
    d.add(w3)

    w4 = RLPath(fillColor=None, strokeColor=gold, strokeWidth=1.05, strokeLineCap=1)
    w4.moveTo(9.4, 12.4)
    w4.curveTo(9.9, 10.4, 10.8, 8.9, 12.2, 7.9)
    d.add(w4)
    return d


def _build_case_pdf_bytes(
    db: Session,
    case: Case,
    current_user: dict,
) -> tuple[bytes, int]:
    """Build single-case PDF bytes using the shared ForensiTrack ReportLab template."""
    case_id = case.id

    # Gather case data (read-only)
    assignments = db.execute(
        select(Profile.full_name, CaseAssignment.assigned_at)
        .join(Profile, CaseAssignment.investigator_id == Profile.id)
        .where(CaseAssignment.case_id == case_id)
        .order_by(CaseAssignment.assigned_at.asc())
    ).all()

    Collector = aliased(Profile)
    Custodian = aliased(Profile)
    Registrant = aliased(Profile)
    evidence_rows = db.execute(
        select(
            Evidence,
            Collector.full_name.label("collector_name"),
            Custodian.full_name.label("custodian_name"),
            Registrant.full_name.label("registrant_name"),
        )
        .join(Collector, Evidence.collected_by == Collector.id)
        .join(Custodian, Evidence.current_custodian == Custodian.id)
        .join(Registrant, Evidence.registered_by == Registrant.id)
        .where(Evidence.case_id == case_id)
        .order_by(Evidence.created_at.asc())
    ).all()

    FromProf = aliased(Profile)
    ToProf = aliased(Profile)
    ByProf = aliased(Profile)
    custody_rows = db.execute(
        select(
            Evidence.id.label("evidence_id"),
            Evidence.evidence_number,
            Evidence.collected_at,
            CustodyTransfer.event_type,
            FromProf.full_name.label("from_name"),
            ToProf.full_name.label("to_name"),
            CustodyTransfer.transfer_reason,
            ByProf.full_name.label("by_name"),
            CustodyTransfer.transferred_at,
        )
        .join(Evidence, CustodyTransfer.evidence_id == Evidence.id)
        .outerjoin(FromProf, CustodyTransfer.from_custodian == FromProf.id)
        .join(ToProf, CustodyTransfer.to_custodian == ToProf.id)
        .join(ByProf, CustodyTransfer.transferred_by == ByProf.id)
        .where(Evidence.case_id == case_id)
        .order_by(CustodyTransfer.transferred_at.asc())
    ).all()

    Verifier = aliased(Profile)
    verification_rows = db.execute(
        select(
            Evidence.id.label("evidence_id"),
            Evidence.evidence_number,
            VerificationHistory.verification_method,
            VerificationHistory.computed_hash,
            VerificationHistory.is_match,
            Verifier.full_name.label("verifier_name"),
            VerificationHistory.verified_at,
        )
        .join(Evidence, VerificationHistory.evidence_id == Evidence.id)
        .join(Verifier, VerificationHistory.verified_by == Verifier.id)
        .where(Evidence.case_id == case_id)
        .order_by(VerificationHistory.verified_at.asc())
    ).all()

    latest_ver_by_ev = {}
    for v in verification_rows:
        latest_ver_by_ev[v.evidence_id] = v

    notes_rows = db.execute(
        select(
            CaseNote.content,
            CaseNote.created_at,
            Profile.full_name.label("author_name"),
        )
        .join(Profile, CaseNote.author_id == Profile.id)
        .where(CaseNote.case_id == case_id)
        .order_by(CaseNote.created_at.asc())
    ).all()

    # 3. Build ReportLab PDF styled after ForensiTrack Case Summary Report reference
    fonts = _ensure_fonts()
    f_display = fonts["display"]
    f_sans = fonts["sans"]
    f_sans_med = fonts["sans_med"]
    f_mono = fonts["mono"]
    f_mono_bold = fonts["mono_bold"]

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=46,
        rightMargin=46,
        topMargin=40,
        bottomMargin=56,
    )

    styles = getSampleStyleSheet()
    gold_heading = colors.HexColor("#8A6D12")
    gold_line = colors.HexColor("#D4AF37")
    section_rule = colors.HexColor("#D9D4C3")
    ink_dark = colors.HexColor("#171717")
    ink_body = colors.HexColor("#404040")
    ink_muted = colors.HexColor("#737373")
    border_light = colors.HexColor("#E5E5E5")

    def _section_header(title: str) -> list:
        return [
            Paragraph(title, section_title_style),
            HRFlowable(width="100%", thickness=0.75, color=section_rule, spaceBefore=0, spaceAfter=9),
        ]

    brand_style = ParagraphStyle(
        "BrandTitle",
        parent=styles["Normal"],
        fontName=f_display,
        fontSize=16.5,
        leading=20,
        textColor=ink_dark,
    )
    report_title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Normal"],
        fontName=f_display,
        fontSize=16,
        leading=19,
        textColor=ink_dark,
        alignment=TA_RIGHT,
    )
    section_title_style = ParagraphStyle(
        "SectionTitle",
        parent=styles["Normal"],
        fontName=f_display,
        fontSize=13.5,
        leading=17,
        textColor=gold_heading,
        spaceBefore=16,
        spaceAfter=3,
    )
    label_style = ParagraphStyle(
        "MetaLabel",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=7.5,
        leading=10,
        textColor=ink_muted,
    )
    value_style = ParagraphStyle(
        "MetaValue",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=9.8,
        leading=13.5,
        textColor=ink_dark,
    )
    value_mono_style = ParagraphStyle(
        "MetaValueMono",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=9.8,
        leading=13.5,
        textColor=ink_dark,
    )
    body_style = ParagraphStyle(
        "BodyText",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=9.5,
        leading=14.5,
        textColor=ink_body,
    )
    card_ev_num_style = ParagraphStyle(
        "CardEvNum",
        parent=styles["Normal"],
        fontName=f_mono_bold,
        fontSize=9,
        leading=12.5,
        textColor=ink_dark,
    )
    card_right_meta_style = ParagraphStyle(
        "CardRightMeta",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=8.3,
        leading=12,
        textColor=ink_muted,
        alignment=TA_RIGHT,
    )
    card_filename_style = ParagraphStyle(
        "CardFilename",
        parent=styles["Normal"],
        fontName=f_mono,
        fontSize=8.8,
        leading=12.5,
        textColor=ink_dark,
    )
    hash_style = ParagraphStyle(
        "HashStyle",
        parent=styles["Normal"],
        fontName=f_mono,
        fontSize=7.5,
        leading=10.5,
        textColor=ink_body,
        wordWrap="CJK",
    )
    card_footer_style = ParagraphStyle(
        "CardFooter",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=8,
        leading=11,
        textColor=ink_muted,
    )
    tbl_hdr_style = ParagraphStyle(
        "TblHdr",
        parent=styles["Normal"],
        fontName=f_sans_med,
        fontSize=7.5,
        leading=10,
        textColor=ink_muted,
    )
    cell_style = ParagraphStyle(
        "CellStyle",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=8.2,
        leading=11.5,
        textColor=ink_body,
    )
    cell_bold_style = ParagraphStyle(
        "CellBoldStyle",
        parent=styles["Normal"],
        fontName=f_sans_med,
        fontSize=8.2,
        leading=11.5,
        textColor=ink_dark,
    )
    cell_mono_style = ParagraphStyle(
        "CellMonoStyle",
        parent=styles["Normal"],
        fontName=f_mono,
        fontSize=7.8,
        leading=11,
        textColor=ink_dark,
    )
    legacy_cell_style = ParagraphStyle(
        "LegacyCellStyle",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=8,
        leading=11,
        textColor=ink_muted,
    )
    note_hdr_style = ParagraphStyle(
        "NoteHdr",
        parent=styles["Normal"],
        fontName=f_sans_med,
        fontSize=8.8,
        leading=12,
        textColor=ink_dark,
    )

    story = []

    # Header Banner (ForensiTrack shield+fingerprint logo + Case Summary Report + Gold Rule)
    header_tbl = Table(
        [
            [
                _brand_mark(),
                Paragraph("ForensiTrack", brand_style),
                Paragraph(
                    f"Case Summary Report<br/><font face='{f_mono}' size='8.5' color='#737373'>{escape(case.case_number)}</font>",
                    report_title_style,
                ),
            ]
        ],
        colWidths=[36, 244, 240],
    )
    header_tbl.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(header_tbl)
    story.append(HRFlowable(width="100%", thickness=1.75, color=gold_line, spaceAfter=14))

    # A. Case Information
    story.extend(_section_header("Case Information"))
    investigator_names = ", ".join(escape(a[0]) for a in assignments) if assignments else "Unassigned"
    status_label = escape(case.status.replace("_", " ").title())
    updated_at_val = getattr(case, "updated_at", None) or case.created_at
    info_data = [
        [
            Paragraph("CASE NUMBER", label_style),
            Paragraph("STATUS", label_style),
        ],
        [
            Paragraph(escape(case.case_number), value_mono_style),
            Paragraph(status_label, value_style),
        ],
        [
            Paragraph("TITLE", label_style),
            Paragraph("ASSIGNED INVESTIGATOR(S)", label_style),
        ],
        [
            Paragraph(escape(case.title), value_style),
            Paragraph(investigator_names, value_style),
        ],
        [
            Paragraph("CREATED", label_style),
            Paragraph("LAST UPDATED", label_style),
        ],
        [
            Paragraph(_format_pht(case.created_at), value_mono_style),
            Paragraph(_format_pht(updated_at_val), value_mono_style),
        ],
    ]
    info_tbl = Table(info_data, colWidths=[260, 260])
    info_tbl.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(info_tbl)
    story.append(Spacer(1, 6))
    story.append(Paragraph(escape(case.description or "No case description provided."), body_style))
    story.append(Spacer(1, 10))

    if getattr(case, "archived_at", None) is not None:
        archiver_name = "Administrator"
        if getattr(case, "archived_by", None):
            archiver_row = db.get(Profile, case.archived_by)
            if archiver_row and archiver_row.full_name:
                archiver_name = archiver_row.full_name
        integrity_summary = getattr(case, "archive_integrity_summary", None) or {}
        integrity_text = (
            integrity_summary.get("summary_text")
            if isinstance(integrity_summary, dict)
            else None
        ) or "Not recorded"
        story.extend(_section_header("Archive Information"))
        arch_data = [
            [
                Paragraph("ARCHIVED ON (PHT)", label_style),
                Paragraph("ARCHIVED BY", label_style),
            ],
            [
                Paragraph(_format_pht(case.archived_at), value_mono_style),
                Paragraph(escape(archiver_name), value_style),
            ],
            [
                Paragraph("ARCHIVE REASON", label_style),
                Paragraph("EVIDENCE INTEGRITY AT ARCHIVE", label_style),
            ],
            [
                Paragraph(escape(getattr(case, "archive_reason", None) or "—"), value_style),
                Paragraph(escape(integrity_text), value_style),
            ],
        ]
        arch_tbl = Table(arch_data, colWidths=[260, 260])
        arch_tbl.setStyle(
            TableStyle(
                [
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 1),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(arch_tbl)
        story.append(Spacer(1, 10))

    # B. Evidence Inventory
    story.extend(_section_header(f"Evidence Inventory ({len(evidence_rows)})"))
    initial_custodian_by_ev = {
        c.evidence_id: c.to_name
        for c in custody_rows
        if c.event_type == "INITIAL_CUSTODY"
    }
    if evidence_rows:
        for ev, coll_name, cust_name, reg_name in evidence_rows:
            size_str = (
                f"{ev.file_size / 1024:.1f} KB"
                if ev.file_size < 1048576
                else f"{ev.file_size / 1048576:.2f} MB"
            )
            ver = latest_ver_by_ev.get(ev.id)
            if ver is not None:
                ver_ts = _format_pht(ver.verified_at)
                ver_label = (
                    f"<font color='#15803D'><b>Last Verified: Match</b></font> ({ver_ts})"
                    if ver.is_match
                    else f"<font color='#DC2626'><b>Last Verified: Mismatch</b></font> ({ver_ts})"
                )
            else:
                ver_label = "<font color='#737373'>Not Yet Verified</font>"

            type_label = escape(ev.file_type or "binary")
            hash_box = Table(
                [[Paragraph(f"SHA-256: {escape(ev.sha256_hash)}", hash_style)]],
                colWidths=[492],
            )
            hash_box.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F5F5F5")),
                        ("LEFTPADDING", (0, 0), (-1, -1), 8),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                        ("TOPPADDING", (0, 0), (-1, -1), 5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )

            init_cust_name = initial_custodian_by_ev.get(ev.id, "—")
            card_meta_row = Table(
                [
                    [
                        Paragraph(f"Collected: <font face='{f_mono}' size='7.5'>{_format_pht(ev.collected_at)}</font>", card_footer_style),
                        Paragraph(f"Registered: <font face='{f_mono}' size='7.5'>{_format_pht(ev.created_at)}</font>", card_footer_style),
                    ],
                    [
                        Paragraph(f"Collector: {escape(coll_name)}", card_footer_style),
                        Paragraph(f"Initial Custodian: {escape(init_cust_name)}", card_footer_style),
                    ],
                    [
                        Paragraph(f"Current Custodian: {escape(cust_name)}", card_footer_style),
                        Paragraph(f"Registered By: {escape(reg_name)}", card_footer_style),
                    ],
                ],
                colWidths=[246, 246],
            )
            card_meta_row.setStyle(
                TableStyle(
                    [
                        ("LEFTPADDING", (0, 0), (-1, -1), 0),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                        ("TOPPADDING", (0, 0), (-1, -1), 1.5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
                    ]
                )
            )

            card_top = Table(
                [
                    [
                        Paragraph(escape(ev.evidence_number), card_ev_num_style),
                        Paragraph(f"{type_label} · {size_str} · {ver_label}", card_right_meta_style),
                    ]
                ],
                colWidths=[130, 362],
            )
            card_top.setStyle(
                TableStyle(
                    [
                        ("LEFTPADDING", (0, 0), (-1, -1), 0),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                        ("TOPPADDING", (0, 0), (-1, -1), 0),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ]
                )
            )

            ev_card = Table(
                [
                    [card_top],
                    [Paragraph(escape(ev.original_filename), card_filename_style)],
                    [hash_box],
                    [card_meta_row],
                ],
                colWidths=[520],
            )
            ev_card.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                        ("BOX", (0, 0), (-1, -1), 0.75, border_light),
                        ("ROUNDEDCORNERS", [6, 6, 6, 6]),
                        ("LEFTPADDING", (0, 0), (-1, -1), 14),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                        ("TOPPADDING", (0, 0), (0, 0), 11),
                        ("TOPPADDING", (0, 1), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (0, -2), 4),
                        ("BOTTOMPADDING", (0, -1), (0, -1), 11),
                    ]
                )
            )
            story.append(KeepTogether([ev_card, Spacer(1, 10)]))
    else:
        story.append(Paragraph("No evidence registered for this case.", body_style))
        story.append(Spacer(1, 8))

    # C. Chain-of-Custody History (persisted custody_transfers only)
    story.extend(_section_header("Chain-of-Custody History"))
    ev_with_initial = {
        c.evidence_id for c in custody_rows if c.event_type == "INITIAL_CUSTODY"
    }
    has_legacy_evidence = any(ev.id not in ev_with_initial for ev, _, _, _ in evidence_rows)

    if custody_rows:
        cust_data = [
            [
                Paragraph("EVIDENCE", tbl_hdr_style),
                Paragraph("EVENT", tbl_hdr_style),
                Paragraph("FROM", tbl_hdr_style),
                Paragraph("TO", tbl_hdr_style),
                Paragraph("DATE & TIME", tbl_hdr_style),
                Paragraph("REASON / DETAILS", tbl_hdr_style),
            ]
        ]

        for c in custody_rows:
            is_initial = c.event_type == "INITIAL_CUSTODY"
            event_label = "Initial Custody" if is_initial else "Transfer"
            from_label = "—" if is_initial else (c.from_name or "Unknown")
            time_label = (
                f"<font face='{f_mono}' size='7.0'>Intake: {_format_pht(c.transferred_at)}</font><br/>"
                f"<font face='{f_mono}' size='7.0' color='#737373'>Collected: {_format_pht(c.collected_at)}</font>"
                if is_initial
                else f"<font face='{f_mono}' size='7.0'>{_format_pht(c.transferred_at)}</font>"
            )
            cust_data.append(
                [
                    Paragraph(escape(c.evidence_number), cell_mono_style),
                    Paragraph(event_label, cell_bold_style if is_initial else cell_style),
                    Paragraph(escape(from_label), cell_style),
                    Paragraph(escape(c.to_name), cell_bold_style),
                    Paragraph(time_label, cell_style),
                    Paragraph(escape(c.transfer_reason), cell_style),
                ]
            )

        cust_table = Table(cust_data, colWidths=[56, 58, 66, 66, 152, 122], repeatRows=1)
        cust_table.setStyle(
            TableStyle(
                [
                    ("LINEBELOW", (0, 0), (-1, 0), 1.0, border_light),
                    ("LINEBELOW", (0, 1), (-1, -1), 0.5, border_light),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        story.append(cust_table)
    else:
        story.append(Paragraph("No persisted chain-of-custody records have been recorded for this case.", body_style))

    if has_legacy_evidence:
        story.append(Spacer(1, 6))
        story.append(
            Paragraph(
                "Historical initial custody events may be unavailable for evidence registered before initial custody "
                "recording was introduced. Collection details are available in the Evidence Inventory.",
                legacy_cell_style,
            )
        )
    story.append(Spacer(1, 10))

    # D. Case Notes
    story.extend(_section_header("Case Notes"))
    if notes_rows:
        for n in notes_rows:
            note_block = KeepTogether(
                [
                    Paragraph(
                        f"{escape(n.author_name)}  <font face='{f_mono}' size='8' color='#737373'>· {_format_pht(n.created_at)}</font>",
                        note_hdr_style,
                    ),
                    Spacer(1, 2),
                    Paragraph(escape(n.content), body_style),
                    Spacer(1, 8),
                ]
            )
            story.append(note_block)
    else:
        story.append(Paragraph("No case notes have been recorded for this case.", body_style))

    gen_time = _format_pht(datetime.now(timezone.utc))
    footer_meta = {
        "generated_at": gen_time,
        "generated_by": current_user.get("full_name") or "System",
        "sans_font": f_sans,
        "mono_font": f_mono,
    }
    doc.build(
        story,
        canvasmaker=lambda *args, **kwargs: _NumberedFooterCanvas(
            *args, footer_meta=footer_meta, **kwargs
        ),
    )
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes, len(evidence_rows)


def generate_case_pdf_report(
    db: Session,
    case_id: UUID,
    current_user: dict,
) -> bytes:
    case = get_case(db, case_id, current_user)
    pdf_bytes, evidence_count = _build_case_pdf_bytes(db=db, case=case, current_user=current_user)

    # Record audit log
    record_audit(
        db=db,
        actor_id=current_user["id"],
        action="REPORT_GENERATED",
        entity_type="CASE",
        entity_id=case_id,
        details={
            "case_number": case.case_number,
            "evidence_count": evidence_count,
            "report_type": "PDF",
        },
    )
    db.commit()

    return pdf_bytes


MAX_BULK_CASE_REPORTS = 25


def _sanitize_case_pdf_filename(
    case_number: str | None,
    case_id: UUID,
    used_names: set[str],
) -> str:
    raw = (case_number or str(case_id)).strip()
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", raw).strip("._") or str(case_id)
    candidate = f"{safe}_Case_Report.pdf"
    if candidate in used_names:
        candidate = f"{safe}_{str(case_id)[:8]}_Case_Report.pdf"
    counter = 2
    while candidate in used_names:
        candidate = f"{safe}_{str(case_id)[:8]}_{counter}_Case_Report.pdf"
        counter += 1
    used_names.add(candidate)
    return candidate


def generate_bulk_cases_report(
    db: Session,
    payload: BulkCaseReportRequest,
    current_admin: dict,
) -> tuple[tempfile.SpooledTemporaryFile, str, str, int]:
    """
    Administrator-only bulk PDF report generator.
    Supports:
    - output_format='zip': ZIP archive of individual Case PDFs
    - output_format='pdf': Single combined PDF merging individual Case PDFs
    Generates PDFs sequentially into a SpooledTemporaryFile using the shared
    _build_case_pdf_bytes() builder and records one BULK_REPORT_GENERATED event.
    """
    if current_admin.get("role") != "administrator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can generate bulk case reports.",
        )

    if payload.scope == "selected":
        unique_ids = list(dict.fromkeys(payload.case_ids))
        if len(unique_ids) > MAX_BULK_CASE_REPORTS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Selected {len(unique_ids)} cases exceeds the maximum of "
                    f"{MAX_BULK_CASE_REPORTS} case reports per export. Narrow your selection "
                    "or generate another batch."
                ),
            )
        found_cases = db.execute(select(Case).where(Case.id.in_(unique_ids))).scalars().all()
        by_id = {c.id: c for c in found_cases}
        missing = [str(cid) for cid in unique_ids if cid not in by_id]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Case(s) not found: {', '.join(missing)}",
            )
        ordered_cases = [by_id[cid] for cid in unique_ids]
        if not payload.include_archived and any(c.archived_at is not None for c in ordered_cases):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="One or more selected cases are archived. Check 'Include Archived Cases' to export them.",
            )
        target_cases = ordered_cases
    else:
        query = select(Case)
        if not payload.include_archived:
            query = query.where(Case.archived_at.is_(None))
        if payload.status:
            query = query.where(Case.status == payload.status)
        target_cases = db.execute(query.order_by(Case.created_at.desc())).scalars().all()

        if not target_cases:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No eligible cases matched the selected report options.",
            )
        if len(target_cases) > MAX_BULK_CASE_REPORTS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Export matches {len(target_cases)} cases, which exceeds the maximum of "
                    f"{MAX_BULK_CASE_REPORTS} case reports per export. Use Selected Cases or filter "
                    "by status to generate a smaller batch."
                ),
            )

    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    tmp_file = tempfile.SpooledTemporaryFile(max_size=10 * 1024 * 1024, mode="w+b")
    try:
        if payload.output_format == "pdf":
            writer = PdfWriter()
            for case in target_cases:
                pdf_bytes, _ = _build_case_pdf_bytes(db=db, case=case, current_user=current_admin)
                reader = PdfReader(io.BytesIO(pdf_bytes))
                for page in reader.pages:
                    writer.add_page(page)
                del pdf_bytes
            writer.write(tmp_file)
            filename = f"ForensiTrack_Bulk_Case_Report_{today_str}.pdf"
            media_type = "application/pdf"
            report_type = "COMBINED_PDF"
        else:
            used_names: set[str] = set()
            with zipfile.ZipFile(tmp_file, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
                for case in target_cases:
                    pdf_bytes, _ = _build_case_pdf_bytes(db=db, case=case, current_user=current_admin)
                    entry_name = _sanitize_case_pdf_filename(case.case_number, case.id, used_names)
                    zf.writestr(entry_name, pdf_bytes)
                    del pdf_bytes
            filename = f"ForensiTrack_Case_Reports_{today_str}.zip"
            media_type = "application/zip"
            report_type = "ZIP_PDF"

        tmp_file.seek(0)
        record_audit(
            db=db,
            actor_id=current_admin["id"],
            action="BULK_REPORT_GENERATED",
            entity_type="CASE",
            entity_id=None,
            details={
                "case_count": len(target_cases),
                "case_numbers": [c.case_number for c in target_cases],
                "include_archived": payload.include_archived,
                "scope": payload.scope,
                "report_type": report_type,
            },
        )
        db.commit()
    except Exception:
        tmp_file.close()
        raise

    return tmp_file, filename, media_type, len(target_cases)


def generate_bulk_cases_zip_report(
    db: Session,
    payload: BulkCaseReportRequest,
    current_admin: dict,
) -> tuple[tempfile.SpooledTemporaryFile, str, int]:
    tmp_file, filename, _, count = generate_bulk_cases_report(db, payload, current_admin)
    return tmp_file, filename, count


MAX_AUDIT_REPORT_RECORDS = 2000


def _summarize_audit_details(details: dict | None, max_len: int = 240) -> str:
    if not details:
        return "—"
    parts = []
    for k, v in details.items():
        val_str = str(v) if not isinstance(v, (dict, list)) else str(v)
        parts.append(f"{k}: {val_str}")
    joined = " · ".join(parts)
    if len(joined) > max_len:
        return joined[: max_len - 15].rstrip() + "... [truncated]"
    return joined


def generate_audit_pdf_report(
    db: Session,
    *,
    current_admin: dict,
    include_recent: bool,
    include_archived: bool,
    use_date_range: bool,
    start_date: date | None = None,
    end_date: date | None = None,
) -> tuple[bytes, int]:
    """
    Generates a compact landscape A4 PDF Audit Activity Report for Administrators.
    """
    if not include_recent and not include_archived:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Select at least one log scope (Recent Logs or Archived Logs).",
        )

    start_dt: datetime | None = None
    end_dt: datetime | None = None
    if use_date_range:
        if start_date is None or end_date is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Both From and To dates are required when filtering by custom date range.",
            )
        if start_date > end_date:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="From date cannot be later than To date.",
            )
        start_dt = datetime(start_date.year, start_date.month, start_date.day, 0, 0, 0)
        end_dt = datetime(end_date.year, end_date.month, end_date.day, 23, 59, 59, 999999)

    if include_recent and include_archived:
        archive_scope = "all"
        scope_label = "Recent & Archived Logs (All)"
    elif include_recent:
        archive_scope = "recent"
        scope_label = "Recent Logs (Unarchived)"
    else:
        archive_scope = "archived"
        scope_label = "Archived Logs"

    date_range_label = (
        f"{start_date.isoformat()} to {end_date.isoformat()} (Inclusive)"
        if use_date_range and start_date and end_date
        else "All dates"
    )

    total, items = list_audit_logs(
        db=db,
        current_user=current_admin,
        archive_scope=archive_scope,
        start_date=start_dt,
        end_date=end_dt,
        sort_order="desc",
        skip=0,
        limit=MAX_AUDIT_REPORT_RECORDS,
    )

    if total > MAX_AUDIT_REPORT_RECORDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Export matches {total} audit records, which exceeds the maximum limit of "
                f"{MAX_AUDIT_REPORT_RECORDS} records per PDF. Narrow the scope or date range and try again."
            ),
        )

    fonts = _ensure_fonts()
    f_display = fonts["display"]
    f_sans = fonts["sans"]
    f_sans_med = fonts["sans_med"]
    f_mono = fonts["mono"]

    page_size = landscape(A4)
    margin_x = 36
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=page_size,
        rightMargin=margin_x,
        leftMargin=margin_x,
        topMargin=30,
        bottomMargin=52,
        title="ForensiTrack Audit Activity Report",
    )

    c_ink = colors.HexColor("#171717")
    c_mute = colors.HexColor("#525252")
    c_line = colors.HexColor("#D4D4D4")
    c_bg_soft = colors.HexColor("#F5F5F5")
    c_gold = colors.HexColor("#8A6D12")

    styles = getSampleStyleSheet()
    brand_title_style = ParagraphStyle(
        "AuditBrandTitle",
        parent=styles["Normal"],
        fontName=f_display,
        fontSize=15,
        textColor=c_ink,
        leading=17,
    )
    report_title_style = ParagraphStyle(
        "AuditReportTitle",
        parent=styles["Normal"],
        fontName=f_sans_med,
        fontSize=12,
        textColor=c_ink,
        alignment=TA_RIGHT,
        leading=15,
    )
    meta_label_style = ParagraphStyle(
        "AuditMetaLabel",
        parent=styles["Normal"],
        fontName=f_sans_med,
        fontSize=7.8,
        textColor=c_mute,
        leading=10,
    )
    meta_val_style = ParagraphStyle(
        "AuditMetaVal",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=8.5,
        textColor=c_ink,
        leading=11,
    )
    th_style = ParagraphStyle(
        "AuditTableHead",
        parent=styles["Normal"],
        fontName=f_sans_med,
        fontSize=8,
        textColor=c_ink,
        leading=10,
    )
    cell_style = ParagraphStyle(
        "AuditTableCell",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=7.8,
        textColor=c_ink,
        leading=10,
        wordWrap="CJK",
    )
    cell_mono_style = ParagraphStyle(
        "AuditTableMono",
        parent=styles["Normal"],
        fontName=f_mono,
        fontSize=7.2,
        textColor=c_ink,
        leading=9.5,
    )
    empty_style = ParagraphStyle(
        "AuditEmpty",
        parent=styles["Normal"],
        fontName=f_sans,
        fontSize=9,
        textColor=c_mute,
        leading=13,
    )

    gen_time = _format_pht(datetime.now(timezone.utc))
    story: list = []

    brand_left = Table(
        [[_brand_mark(), Paragraph("ForensiTrack", brand_title_style)]],
        colWidths=[32, 180],
    )
    brand_left.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )

    header_tbl = Table(
        [[brand_left, Paragraph("Audit Activity Report", report_title_style)]],
        colWidths=[420, 350],
    )
    header_tbl.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(header_tbl)
    story.append(HRFlowable(width="100%", thickness=1.0, color=c_gold, spaceAfter=8))

    meta_tbl = Table(
        [
            [
                Paragraph("SCOPE", meta_label_style),
                Paragraph("DATE RANGE", meta_label_style),
                Paragraph("GENERATED (PHT)", meta_label_style),
                Paragraph("TOTAL RECORDS", meta_label_style),
            ],
            [
                Paragraph(escape(scope_label), meta_val_style),
                Paragraph(escape(date_range_label), meta_val_style),
                Paragraph(escape(f"{gen_time} PHT"), meta_val_style),
                Paragraph(str(total), meta_val_style),
            ],
        ],
        colWidths=[210, 230, 200, 130],
    )
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), c_bg_soft),
                ("BOX", (0, 0), (-1, -1), 0.6, c_line),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, 0), 5),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
                ("TOPPADDING", (0, 1), (-1, 1), 0),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 6),
            ]
        )
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 10))

    if items:
        table_rows = [
            [
                Paragraph("TIMESTAMP (PHT)", th_style),
                Paragraph("USER", th_style),
                Paragraph("ACTION", th_style),
                Paragraph("RECORD TYPE", th_style),
                Paragraph("DETAILS", th_style),
            ]
        ]
        for entry in items:
            ts_str = _format_pht(entry.get("created_at"))
            actor_display = entry.get("actor_name") or (
                str(entry["actor_id"]) if entry.get("actor_id") else "System"
            )
            action_label = format_action_label(str(entry.get("action") or ""))
            record_type = str(entry.get("entity_type") or "—")
            details_text = _summarize_audit_details(entry.get("details"))

            table_rows.append(
                [
                    Paragraph(escape(ts_str), cell_mono_style),
                    Paragraph(escape(actor_display), cell_style),
                    Paragraph(escape(action_label), cell_style),
                    Paragraph(escape(record_type), cell_mono_style),
                    Paragraph(escape(details_text), cell_style),
                ]
            )

        audit_tbl = Table(
            table_rows,
            colWidths=[118, 112, 140, 78, 322],
            repeatRows=1,
        )
        audit_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), c_bg_soft),
                    ("LINEBELOW", (0, 0), (-1, 0), 0.8, c_ink),
                    ("LINEBELOW", (0, 1), (-1, -1), 0.4, c_line),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(audit_tbl)
    else:
        story.append(
            Paragraph(
                "No audit records matched the selected scope and date range.",
                empty_style,
            )
        )

    footer_meta = {
        "generated_at": gen_time,
        "generated_by": current_admin.get("full_name") or "Administrator",
        "sans_font": f_sans,
        "mono_font": f_mono,
        "page_size": page_size,
        "margin_x": margin_x,
    }
    doc.build(
        story,
        canvasmaker=lambda *args, **kwargs: _NumberedFooterCanvas(
            *args, footer_meta=footer_meta, **kwargs
        ),
    )
    pdf_bytes = buffer.getvalue()
    buffer.close()

    record_audit(
        db=db,
        actor_id=current_admin["id"],
        action="AUDIT_REPORT_GENERATED",
        entity_type="AUDIT",
        entity_id=None,
        details={
            "scope": archive_scope,
            "include_recent": include_recent,
            "include_archived": include_archived,
            "use_date_range": use_date_range,
            "start_date": start_date.isoformat() if use_date_range and start_date else None,
            "end_date": end_date.isoformat() if use_date_range and end_date else None,
            "exported_count": total,
            "report_type": "PDF",
        },
    )
    db.commit()

    return pdf_bytes, total
