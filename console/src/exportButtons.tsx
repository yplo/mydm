// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-2.1-only
import { FileSpreadsheet, FileText } from "lucide-react";
import { t } from "./i18n";

/** Two small buttons: export to Excel (.xlsx) or CSV. */
export function ExportButtons({ onExport, disabled, label }: { onExport: (format: "xlsx" | "csv") => void; disabled?: boolean; label?: string }) {
  return (
    <span className="export-buttons" role="group" aria-label={label ?? t("Export for review")}>
      <button className="small" disabled={disabled} title={t("Download as an Excel workbook (.xlsx)")} onClick={() => onExport("xlsx")}>
        <FileSpreadsheet aria-hidden="true" />
        {t("Excel")}
      </button>
      <button className="small" disabled={disabled} title={t("Download as comma-separated values (.csv)")} onClick={() => onExport("csv")}>
        <FileText aria-hidden="true" />
        {t("CSV")}
      </button>
    </span>
  );
}
