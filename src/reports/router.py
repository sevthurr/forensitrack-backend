from uuid import UUID
from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user
from src.database.core import get_db
from src.reports.service import generate_case_pdf_report

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("/cases/{case_id}/pdf")
def get_case_report_pdf(
    case_id: UUID,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Generate and download a comprehensive, cryptographically verified PDF report for an investigation case.
    Administrators can generate reports for all cases; Investigators only for assigned cases.
    """
    pdf_bytes = generate_case_pdf_report(db=db, case_id=case_id, current_user=current_user)

    filename = f"Case_Report_{case_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )
