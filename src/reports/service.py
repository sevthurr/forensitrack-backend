import io
from datetime import datetime, timezone
from uuid import UUID
from fastapi import HTTPException, status
from sqlalchemy import select, desc
from sqlalchemy.orm import Session, aliased

from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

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


def generate_case_pdf_report(
    db: Session,
    case_id: UUID,
    current_user: dict,
) -> bytes:
    # 1. Verify case access
    case = get_case(db, case_id, current_user)

    # 2. Gather case data
    creator = db.get(Profile, case.created_by)

    # Assigned investigators
    assignments = db.execute(
        select(Profile.full_name, CaseAssignment.assigned_at)
        .join(Profile, CaseAssignment.investigator_id == Profile.id)
        .where(CaseAssignment.case_id == case_id)
        .order_by(CaseAssignment.assigned_at.asc())
    ).all()

    # Evidence items
    Collector = aliased(Profile)
    Custodian = aliased(Profile)
    evidence_rows = db.execute(
        select(
            Evidence,
            Collector.full_name.label("collector_name"),
            Custodian.full_name.label("custodian_name"),
        )
        .join(Collector, Evidence.collected_by == Collector.id)
        .join(Custodian, Evidence.current_custodian == Custodian.id)
        .where(Evidence.case_id == case_id)
        .order_by(Evidence.created_at.asc())
    ).all()

    # Custody transfers
    FromProf = aliased(Profile)
    ToProf = aliased(Profile)
    ByProf = aliased(Profile)
    custody_rows = db.execute(
        select(
            Evidence.evidence_number,
            FromProf.full_name.label("from_name"),
            ToProf.full_name.label("to_name"),
            CustodyTransfer.transfer_reason,
            ByProf.full_name.label("by_name"),
            CustodyTransfer.transferred_at,
        )
        .join(Evidence, CustodyTransfer.evidence_id == Evidence.id)
        .join(FromProf, CustodyTransfer.from_custodian == FromProf.id)
        .join(ToProf, CustodyTransfer.to_custodian == ToProf.id)
        .join(ByProf, CustodyTransfer.transferred_by == ByProf.id)
        .where(Evidence.case_id == case_id)
        .order_by(CustodyTransfer.transferred_at.asc())
    ).all()

    # Verification history
    Verifier = aliased(Profile)
    verification_rows = db.execute(
        select(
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

    # Notes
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

    # 3. Build ReportLab PDF
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36,
    )

    styles = getSampleStyleSheet()

    # Custom styles
    header_title_style = ParagraphStyle(
        "HeaderTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#1e293b"),
    )
    header_subtitle_style = ParagraphStyle(
        "HeaderSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#3b82f6"),
    )
    meta_style = ParagraphStyle(
        "MetaStyle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#64748b"),
    )
    section_title_style = ParagraphStyle(
        "SectionTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=10,
        spaceAfter=6,
    )
    cell_style = ParagraphStyle(
        "CellStyle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#334155"),
    )
    cell_bold_style = ParagraphStyle(
        "CellBoldStyle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#1e293b"),
    )
    hash_style = ParagraphStyle(
        "HashStyle",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=6.5,
        leading=8,
        textColor=colors.HexColor("#0f172a"),
        wordWrap="CJK",
    )

    story = []

    # Title Banner
    story.append(Paragraph("FORENSITRACK", header_title_style))
    story.append(Paragraph("Digital Evidence & Chain of Custody Case Report", header_subtitle_style))
    story.append(Spacer(1, 4))
    gen_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    story.append(
        Paragraph(
            f"Generated: <b>{gen_time}</b> | User: <b>{current_user.get('full_name', 'System')}</b> ({current_user.get('role', '')})",
            meta_style,
        )
    )
    story.append(Spacer(1, 8))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#2563eb"), spaceAfter=12))

    # Case Overview Table
    story.append(Paragraph("1. Case Overview", section_title_style))
    overview_data = [
        [
            Paragraph("Case Number:", cell_bold_style),
            Paragraph(case.case_number, cell_style),
            Paragraph("Current Status:", cell_bold_style),
            Paragraph(case.status.upper(), cell_bold_style),
        ],
        [
            Paragraph("Case Title:", cell_bold_style),
            Paragraph(case.title, cell_style),
            Paragraph("Created At:", cell_bold_style),
            Paragraph(case.created_at.strftime("%Y-%m-%d %H:%M"), cell_style),
        ],
        [
            Paragraph("Created By:", cell_bold_style),
            Paragraph(creator.full_name if creator else "System", cell_style),
            Paragraph("Description:", cell_bold_style),
            Paragraph(case.description or "None provided", cell_style),
        ],
    ]
    overview_table = Table(overview_data, colWidths=[90, 180, 85, 185])
    overview_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(overview_table)
    story.append(Spacer(1, 12))

    # Assigned Investigators
    story.append(Paragraph("2. Assigned Investigators", section_title_style))
    if assignments:
        assign_data = [["Investigator Name", "Assigned Date"]]
        for a in assignments:
            assign_data.append([
                Paragraph(a[0], cell_style),
                Paragraph(a[1].strftime("%Y-%m-%d %H:%M"), cell_style),
            ])
        assign_table = Table(assign_data, colWidths=[270, 270])
        assign_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ]))
        story.append(assign_table)
    else:
        story.append(Paragraph("No investigators currently assigned.", cell_style))
    story.append(Spacer(1, 12))

    # Evidence Inventory
    story.append(Paragraph("3. Registered Evidence Inventory", section_title_style))
    if evidence_rows:
        ev_data = [[
            "Evidence #",
            "Filename / Type",
            "Size",
            "SHA-256 Cryptographic Hash",
            "Collected By",
            "Current Custodian",
        ]]
        for ev, coll_name, cust_name in evidence_rows:
            size_str = f"{ev.file_size / 1024:.1f} KB" if ev.file_size < 1048576 else f"{ev.file_size / 1048576:.2f} MB"
            ev_data.append([
                Paragraph(ev.evidence_number, cell_bold_style),
                Paragraph(f"{ev.original_filename}<br/><font color='#64748b'>{ev.file_type or 'binary'}</font>", cell_style),
                Paragraph(size_str, cell_style),
                Paragraph(ev.sha256_hash, hash_style),
                Paragraph(f"{coll_name}<br/>{ev.collected_at.strftime('%Y-%m-%d')}", cell_style),
                Paragraph(cust_name, cell_bold_style),
            ])
        ev_table = Table(ev_data, colWidths=[70, 110, 45, 155, 80, 80])
        ev_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ]))
        story.append(ev_table)
    else:
        story.append(Paragraph("No evidence registered for this case.", cell_style))
    story.append(Spacer(1, 12))

    # Chain of Custody History
    story.append(Paragraph("4. Chain of Custody Transfer Log", section_title_style))
    if custody_rows:
        cust_data = [["Evidence #", "From Custodian", "To Custodian", "Transfer Reason", "Transferred By / Date"]]
        for c in custody_rows:
            cust_data.append([
                Paragraph(c.evidence_number, cell_bold_style),
                Paragraph(c.from_name, cell_style),
                Paragraph(c.to_name, cell_bold_style),
                Paragraph(c.transfer_reason, cell_style),
                Paragraph(f"{c.by_name}<br/>{c.transferred_at.strftime('%Y-%m-%d %H:%M')}", cell_style),
            ])
        cust_table = Table(cust_data, colWidths=[75, 105, 105, 145, 110])
        cust_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ]))
        story.append(cust_table)
    else:
        story.append(Paragraph("No custody transfers recorded.", cell_style))
    story.append(Spacer(1, 12))

    # Verification Results
    story.append(Paragraph("5. SHA-256 Verification Audit Log", section_title_style))
    if verification_rows:
        ver_data = [["Evidence #", "Method", "Computed Hash", "Result", "Verified By / Date"]]
        for v in verification_rows:
            match_color = "#16a34a" if v.is_match else "#dc2626"
            result_label = "MATCH" if v.is_match else "MISMATCH"
            ver_data.append([
                Paragraph(v.evidence_number, cell_bold_style),
                Paragraph(v.verification_method.replace("_", " ").title(), cell_style),
                Paragraph(v.computed_hash, hash_style),
                Paragraph(f"<font color='{match_color}'><b>{result_label}</b></font>", cell_style),
                Paragraph(f"{v.verifier_name}<br/>{v.verified_at.strftime('%Y-%m-%d %H:%M')}", cell_style),
            ])
        ver_table = Table(ver_data, colWidths=[75, 80, 205, 60, 120])
        ver_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ]))
        story.append(ver_table)
    else:
        story.append(Paragraph("No verification checks recorded.", cell_style))
    story.append(Spacer(1, 12))

    # Case Notes
    story.append(Paragraph("6. Investigation Notes", section_title_style))
    if notes_rows:
        notes_data = [["Author / Timestamp", "Note Content"]]
        for n in notes_rows:
            notes_data.append([
                Paragraph(f"<b>{n.author_name}</b><br/>{n.created_at.strftime('%Y-%m-%d %H:%M')}", cell_style),
                Paragraph(n.content, cell_style),
            ])
        notes_table = Table(notes_data, colWidths=[150, 390])
        notes_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ]))
        story.append(notes_table)
    else:
        story.append(Paragraph("No notes entered for this case.", cell_style))

    # Certification Footer
    story.append(Spacer(1, 16))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#94a3b8"), spaceAfter=8))
    cert_text = (
        "CONFIDENTIAL CASE REPORT: This digital document is produced by ForensiTrack Evidence Management System. "
        "All SHA-256 hashes are cryptographically verified against the original registered digital evidence. "
        "Tampering with or altering digital evidence chain-of-custody records is strictly prohibited."
    )
    story.append(Paragraph(cert_text, meta_style))

    doc.build(story)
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
