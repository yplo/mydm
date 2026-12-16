// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
package net.yplo.mydm.core;

/** Signing-key roles and which payload types each may sign (mirrors mdm_core::keys). */
public enum KeyRole {
    TRUST_ROOT, POLICY, COMMAND, RELEASE, UNKNOWN;

    public static KeyRole parse(String s) {
        if (s == null) return UNKNOWN;
        switch (s) {
            case "trust_root": return TRUST_ROOT;
            case "policy": return POLICY;
            case "command": return COMMAND;
            case "release": return RELEASE;
            default: return UNKNOWN;
        }
    }

    public boolean covers(String payloadType) {
        switch (this) {
            case TRUST_ROOT:
                return "key_manifest".equals(payloadType);
            case POLICY:
                switch (payloadType) {
                    case "policy_version": case "group_manifest": case "agent_config": case "server_trust":
                    case "mesh_acl": case "compliance_profile":
                        return true;
                    default:
                        return false;
                }
            case COMMAND:
                switch (payloadType) {
                    case "command": case "plan_approval": case "timestamp": case "discovery": case "group_membership":
                    case "compliance_evidence":
                        return true;
                    default:
                        return false;
                }
            case RELEASE:
                switch (payloadType) {
                    case "agent_release": case "upgrade_bundle": case "content_bundle": case "update_bundle":
                        return true;
                    default:
                        return false;
                }
            default:
                return false;
        }
    }

    /** Statuses whose signatures still verify: next, active, retiring. */
    public static boolean statusVerifies(String status) {
        return "next".equals(status) || "active".equals(status) || "retiring".equals(status);
    }
}
