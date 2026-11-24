"""Report generation package."""
from scanner.report.json_report import write_json_report
from scanner.report.html_report import write_html_report

__all__ = ["write_json_report", "write_html_report"]