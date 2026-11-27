import io
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from sqlalchemy import select
from sqlalchemy.orm import Session, aliased

from reportlab.lib.pagesizes import letter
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
from src.audit.service import record_audit
from src.cases.service import get_case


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
        width, _ = letter
        left_x = 46
        right_x = width - 46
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


def generate_case_pdf_report(
    db: Session,
    case_id: UUID,
    current_user: dict,
) -> bytes:
    # 1. Verify case access
    case = get_case(db, case_id, current_user)

    # 2. Gather case data (read-only)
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

    # Record audit log
    record_audit(
        db=db,
        actor_id=current_user["id"],
        action="REPORT_GENERATED",
        entity_type="CASE",
        entity_id=case_id,
        details={
            "case_number": case.case_number,
            "evidence_count": len(evidence_rows),
            "report_type": "PDF",
        },
    )
    db.commit()

    return pdf_bytes
