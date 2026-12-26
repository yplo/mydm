// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What the server reads in a certificate (POST /certificates/inspect), for the editor of CA
// certificate settings.
import { api } from "./api";

export interface Inspected {
  name: string;
  issuer: string;
  sha256: string;
  not_after: string | null;
  is_ca: boolean;
  /** Signed with its own key: a root. An older server doesn't say. */
  self_signed?: boolean;
}

export const inspect = (x509: string) => api.post<Inspected>("/certificates/inspect", { x509 });
