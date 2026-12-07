from uuid import UUID
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user, require_administrator
from src.database.core import get_db
from src.rate_limiting import limiter
from src.reports.schemas import BulkCaseReportRequest
from src.reports.service import generate_bulk_cases_report, generate_case_pdf_report

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.post("/cases/bulk")
@limiter.limit("3/minute")
def export_bulk_case_reports(
    request: Request,
    payload: BulkCaseReportRequest,
    current_admin: dict = Depends(require_administrator),
    db: Session = Depends(get_db),
):
    """
    Administrator-only endpoint to generate either a combined PDF or a ZIP
    archive containing individual case PDF reports (maximum 25 cases per request).
    """
    tmp_file, filename, media_type, _ = generate_bulk_cases_report(
        db=db,
        payload=payload,
        current_admin=current_admin,
    )

    def _stream_file():
        try:
            while True:
                chunk = tmp_file.read(65536)
                if not chunk:
                    break
                yield chunk
        finally:
            tmp_file.close()

    return StreamingResponse(
        _stream_file(),
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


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
