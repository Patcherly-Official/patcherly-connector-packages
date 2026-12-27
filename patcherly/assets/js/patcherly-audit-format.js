/*!
 * Audit event labels, badge tones, and dashboard deep-links for the WP Home
 * "Recent audit events" table. EVENT_LABELS, CATEGORY_LABELS, EVENT_VARIANT, and
 * ACTOR_VARIANT are generated from config/audit_display.yaml (see
 * config/generate_audit_display.py). Event outline + category light tones:
 * `patcherly-connector.css` `.patcherly-audit-panel` tokens mirror dashboard-next.
 */
(function (global) {
  if (global.PatcherlyAuditFormat) return;
  var __ = wp.i18n.__;

/* BEGIN GENERATED_AUDIT_DISPLAY */
  var EVENT_LABELS = {
    "access_denied": __("Access Denied", 'patcherly'),
    "acknowledge": __("Alert Acknowledged", 'patcherly'),
    "activate_cascade": __("Activate Cascade", 'patcherly'),
    "add_language_framework": __("Language/Framework Added", 'patcherly'),
    "add_language_framework_requested": __("Language/Framework Add Requested", 'patcherly'),
    "agent_deactivated": __("Agent Deactivated", 'patcherly'),
    "agent_needs_reauth": __("Agent Needs Re-auth", 'patcherly'),
    "agent_presence_changed": __("Agent Presence Changed", 'patcherly'),
    "ai_language_frameworks_update": __("Language/Framework Catalog Updated", 'patcherly'),
    "ai_template_created": __("AI Template Created", 'patcherly'),
    "ai_template_deleted": __("AI Template Deleted", 'patcherly'),
    "ai_template_downloaded": __("AI Template Downloaded", 'patcherly'),
    "ai_template_reset": __("AI Template Reset to Default", 'patcherly'),
    "ai_template_set_default": __("AI Template Set as Default", 'patcherly'),
    "ai_template_updated": __("AI Template Updated", 'patcherly'),
    "analysis_completed": __("Analysis Complete", 'patcherly'),
    "analysis_failed": __("Analysis Failed", 'patcherly'),
    "analysis_materials_provided": __("Analysis Materials Provided", 'patcherly'),
    "analysis_rejected_no_file_path": __("Analysis Rejected (No File Path)", 'patcherly'),
    "analysis_started": __("Analysis Started", 'patcherly'),
    "analyze_async": __("Analysis Queued", 'patcherly'),
    "anonymized_outcomes_purge": __("Anonymized Outcomes Purge", 'patcherly'),
    "anonymized_outcomes_purge_dry_run": __("Anonymized Outcomes Purge (Dry Run)", 'patcherly'),
    "approve": __("Approve", 'patcherly'),
    "archive_price": __("Price Archived", 'patcherly'),
    "archive_product": __("Product Archived", 'patcherly'),
    "auth_email_delivery_failed": __("Auth Email Delivery Failed", 'patcherly'),
    "auto_analysis_toggled": __("Auto Analysis Toggled", 'patcherly'),
    "auto_apply_blocked_connector_approve": __("Auto Apply Blocked", 'patcherly'),
    "auto_apply_toggled": __("Auto Apply Toggled", 'patcherly'),
    "auto_ban_ip": __("IP Auto-Banned", 'patcherly'),
    "auto_rotate": __("Auto Rotate", 'patcherly'),
    "backup_created": __("Backup Created", 'patcherly'),
    "batch_ingest_rejected": __("Batch Ingest Rejected", 'patcherly'),
    "billing_misconfigured": __("Billing Misconfigured", 'patcherly'),
    "billing_webhook_received": __("Billing Webhook Received", 'patcherly'),
    "broadcast_updated": __("Broadcast Updated", 'patcherly'),
    "bulk_action": __("Bulk Action", 'patcherly'),
    "bulk_email_send": __("Bulk Email Send", 'patcherly'),
    "bulk_email_test": __("Bulk Email Test", 'patcherly'),
    "chat_integration_channel_updated": __("Chat Integration Channel Updated", 'patcherly'),
    "chat_integration_connected": __("Chat Integration Connected", 'patcherly'),
    "chat_integration_delivery_failed": __("Chat Integration Delivery Failed", 'patcherly'),
    "chat_integration_disconnected": __("Chat Integration Disconnected", 'patcherly'),
    "chat_integration_test_sent": __("Chat Integration Test Sent", 'patcherly'),
    "chat_webhook_settings_updated": __("Chat Webhook Settings Updated", 'patcherly'),
    "checkout_session_verified": __("Checkout Session Verified", 'patcherly'),
    "cleanup_mongodb_backups": __("MongoDB Backups Cleaned Up", 'patcherly'),
    "connector_initiated": __("Connector Initiated", 'patcherly'),
    "connector_refused_suspicious_patch": __("Connector Refused Suspicious Patch", 'patcherly'),
    "connector_update_failed": __("Connector Update Failed", 'patcherly'),
    "connector_update_requested": __("Connector Update Requested", 'patcherly'),
    "connector_update_succeeded": __("Connector Update Succeeded", 'patcherly'),
    "context_refresh": __("Context Refresh", 'patcherly'),
    "context_upload_rejected": __("Context upload rejected", 'patcherly'),
    "context_uploaded": __("Context Uploaded", 'patcherly'),
    "create": __("Create", 'patcherly'),
    "create_entitlement_type": __("Entitlement Type Created", 'patcherly'),
    "create_mongodb_backup": __("MongoDB Backup Created", 'patcherly'),
    "create_price": __("Price Created", 'patcherly'),
    "create_product": __("Product Created", 'patcherly'),
    "deactivate_cascade": __("Deactivate Cascade", 'patcherly'),
    "delete_entitlement_type": __("Entitlement Type Deleted", 'patcherly'),
    "delete_mongodb_backup": __("MongoDB Backup Deleted", 'patcherly'),
    "delete_price": __("Price Deleted", 'patcherly'),
    "deletion_mark_reconciled": __("Deletion Mark Reconciled", 'patcherly'),
    "deletion_scheduled": __("Deletion Scheduled", 'patcherly'),
    "disable": __("Disable", 'patcherly'),
    "dismiss": __("Reject patch", 'patcherly'),
    "email_failed": __("Email Failed", 'patcherly'),
    "email_sent": __("Email Sent", 'patcherly'),
    "email_unsubscribed": __("Email Unsubscribed", 'patcherly'),
    "email_verified": __("Email Verified", 'patcherly'),
    "email_verify_failed": __("Email Verify Failed", 'patcherly'),
    "enable": __("Enable", 'patcherly'),
    "error_deduplicated": __("Deduplicated", 'patcherly'),
    "error_deleted": __("Error Deleted", 'patcherly'),
    "error_ignored": __("Error Ignored", 'patcherly'),
    "error_ingest_rejected": __("Error Detection Rejected", 'patcherly'),
    "error_ingested": __("Error Detected", 'patcherly'),
    "error_suspicious_verdict_overridden": __("Suspicious Verdict Overridden", 'patcherly'),
    "error_unignored": __("Error Unignored", 'patcherly'),
    "errors_deleted_bulk": __("Errors Deleted (Bulk)", 'patcherly'),
    "execute_tests": __("Execute Tests", 'patcherly'),
    "failed_login": __("Failed Login", 'patcherly'),
    "finalize_registration": __("Registration Finalized", 'patcherly'),
    "fix_applied": __("Fix Applied", 'patcherly'),
    "fix_apply_dispatch_retried": __("Apply Dispatch Retried", 'patcherly'),
    "fix_apply_dispatched": __("Apply Dispatched", 'patcherly'),
    "fix_apply_redispatched": __("Apply Re-dispatched", 'patcherly'),
    "fix_apply_step": __("Patching Step", 'patcherly'),
    "fix_approved": __("Fix Approved", 'patcherly'),
    "fix_blocked": __("Fix Blocked", 'patcherly'),
    "fix_dismissed": __("Patch Rejected", 'patcherly'),
    "fix_failed": __("Fix Failed", 'patcherly'),
    "fix_marked_fixed": __("Marked Fixed", 'patcherly'),
    "fix_rejected_patch": __("Patch Rejected", 'patcherly'),
    "fix_rollback": __("Fix Rollback", 'patcherly'),
    "full_database_reset": __("Full Database Reset", 'patcherly'),
    "generate_tests": __("Generate Tests", 'patcherly'),
    "get_backup_info": __("Backup Info", 'patcherly'),
    "github_app_connected": __("GitHub App Connected", 'patcherly'),
    "github_app_disconnected": __("GitHub App Disconnected", 'patcherly'),
    "hard_delete": __("Hard Delete", 'patcherly'),
    "hard_delete_cascade": __("Hard Delete Cascade", 'patcherly'),
    "health_check": __("Health Check", 'patcherly'),
    "ignore": __("Error Ignored", 'patcherly'),
    "import_stripe_price": __("Stripe Price Imported", 'patcherly'),
    "import_stripe_product": __("Stripe Product Imported", 'patcherly'),
    "ingest_contract_violation": __("Ingest Contract Violation", 'patcherly'),
    "ip_auto_banned": __("IP Auto-Banned", 'patcherly'),
    "ip_unblocked": __("IP Unblocked", 'patcherly'),
    "lifetime_forfeit": __("Lifetime Plan Forfeited", 'patcherly'),
    "lifetime_grant": __("Lifetime Plan Granted", 'patcherly'),
    "lift_post_restore_maintenance": __("Post-Restore Maintenance Lifted", 'patcherly'),
    "link_replaces": __("Product Replacement Linked", 'patcherly'),
    "link_stripe_price": __("Stripe Price Linked", 'patcherly'),
    "link_stripe_product": __("Stripe Product Linked", 'patcherly'),
    "list_backups": __("List Backups", 'patcherly'),
    "log_path_policy_violation": __("Log Path Policy Violation", 'patcherly'),
    "login_critical_error": __("Login Critical Error", 'patcherly'),
    "login_failed": __("Failed Login", 'patcherly'),
    "login_locked_out": __("Login Locked Out", 'patcherly'),
    "login_success": __("Successful Login", 'patcherly'),
    "logout": __("Logout", 'patcherly'),
    "low_confidence_approve_acknowledged": __("Low Confidence Approve Acknowledged", 'patcherly'),
    "manual_review_required": __("Manual Review", 'patcherly'),
    "mark_fixed": __("Mark Fixed", 'patcherly'),
    "mcp_oauth_authorized": __("MCP Connected", 'patcherly'),
    "mcp_oauth_session_expired": __("MCP Session Expired", 'patcherly'),
    "mcp_policy_updated": __("MCP Policy Updated", 'patcherly'),
    "mcp_tool_denied": __("MCP Tool Denied", 'patcherly'),
    "mcp_tool_failed": __("MCP Tool Failed", 'patcherly'),
    "mcp_tool_invoked": __("MCP Tool Invoked", 'patcherly'),
    "metrics_rollup_recompute": __("Metrics Rollup Recompute", 'patcherly'),
    "mfa_enroll": __("MFA Enroll", 'patcherly'),
    "mfa_recovery_code_failed": __("MFA Recovery Code Failed", 'patcherly'),
    "mfa_recovery_code_login": __("MFA Recovery Code Login", 'patcherly'),
    "mfa_recovery_codes_regenerate_failed": __("MFA Recovery Codes Regenerate Failed", 'patcherly'),
    "mfa_recovery_codes_regenerated": __("MFA Recovery Codes Regenerated", 'patcherly'),
    "mfa_reset_by_admin": __("MFA Reset By Admin", 'patcherly'),
    "mfa_reset_by_admin_denied": __("MFA Reset Denied", 'patcherly'),
    "mfa_setup": __("MFA Setup", 'patcherly'),
    "mfa_verify": __("MFA Verify", 'patcherly'),
    "mfa_verify_failed": __("MFA Verify Failed", 'patcherly'),
    "mfa_verify_success": __("MFA Verify Success", 'patcherly'),
    "mint_ingest_test_link": __("Ingest Test Link Minted", 'patcherly'),
    "notification_deleted": __("Notification Deleted", 'patcherly'),
    "notification_preferences_updated": __("Notification Preferences Updated", 'patcherly'),
    "notification_read": __("Notification Read", 'patcherly'),
    "notifications_bulk_deleted": __("Notifications Bulk Deleted", 'patcherly'),
    "notifications_read_all": __("Notifications Marked Read", 'patcherly'),
    "oauth_device_approved": __("OAuth Device Approved", 'patcherly'),
    "oauth_linked": __("Social Account Linked", 'patcherly'),
    "oauth_refresh_reuse_detected": __("OAuth Refresh Reuse Detected", 'patcherly'),
    "oauth_token_issued": __("Token Issued", 'patcherly'),
    "oauth_token_refreshed": __("Token Refreshed", 'patcherly'),
    "oauth_token_revoked": __("Token Revoked", 'patcherly'),
    "oauth_tokens_revoked": __("OAuth Tokens Revoked", 'patcherly'),
    "oauth_unlinked": __("Social Account Unlinked", 'patcherly'),
    "output_scan_fp_dismissed": __("Output Scan FP Dismissed", 'patcherly'),
    "owner_workspace_deleted": __("Owner Workspace Deleted", 'patcherly'),
    "password_changed": __("Password Changed", 'patcherly'),
    "password_reset": __("Password Reset", 'patcherly'),
    "password_reset_failed": __("Password Reset Failed", 'patcherly'),
    "patch_quarantined_suspicious": __("Patch Quarantined (Suspicious)", 'patcherly'),
    "patch_quarantined_suspicious_refused": __("Patch Quarantine Refused", 'patcherly'),
    "plan_downgrade_applied": __("Plan Downgrade Applied", 'patcherly'),
    "plan_limits_applied": __("Plan Limits Applied", 'patcherly'),
    "plan_migration_confirmed": __("Plan Migration Confirmed", 'patcherly'),
    "plan_migration_declined": __("Plan Migration Declined", 'patcherly'),
    "post_apply_config_updated": __("App Restart Config Updated", 'patcherly'),
    "post_apply_force_disabled": __("App Restart Force Disabled", 'patcherly'),
    "post_apply_review_cleared": __("App Restart Review Cleared", 'patcherly'),
    "post_apply_toggled": __("App Restart Toggled", 'patcherly'),
    "post_restore_enable_maintenance": __("Post-Restore Maintenance Enabled", 'patcherly'),
    "post_restore_reset_superadmin_mfa": __("Post-Restore SA MFA Reset", 'patcherly'),
    "post_restore_run_checks": __("Post-Restore Checks Run", 'patcherly'),
    "post_restore_sync_billing": __("Post-Restore Billing Synced", 'patcherly'),
    "privilege_escalation": __("Privilege Escalation", 'patcherly'),
    "privilege_escalation_attempt": __("Privilege Escalation", 'patcherly'),
    "prompt_injection_output_scan_shadow": __("Prompt Injection Scan (Shadow)", 'patcherly'),
    "push_pending_price_to_stripe": __("Pending Price Pushed To Stripe", 'patcherly'),
    "rate_limit_exceeded": __("Rate Limit Exceeded", 'patcherly'),
    "registration_critical_error": __("Registration Critical Error", 'patcherly'),
    "registration_field_created": __("Registration Field Created", 'patcherly'),
    "registration_field_deleted": __("Registration Field Deleted", 'patcherly'),
    "registration_field_updated": __("Registration Field Updated", 'patcherly'),
    "registration_fields_reordered": __("Registration Fields Reordered", 'patcherly'),
    "reject_patch": __("Reject patch", 'patcherly'),
    "reorder_product_plans": __("Product Plans Reordered", 'patcherly'),
    "report_test_results": __("Test Results Reported", 'patcherly'),
    "rescue_ping": __("Rescue Ping", 'patcherly'),
    "reseed_entitlement_types_from_schema": __("Entitlement Types Reseeded", 'patcherly'),
    "reset": __("Error Reset", 'patcherly'),
    "restore_database": __("Database Restored", 'patcherly'),
    "retry_apply": __("Retry Patch", 'patcherly'),
    "rollback_completed": __("Rollback Done", 'patcherly'),
    "rollback_failed": __("Rollback Failed", 'patcherly'),
    "rollback_initiated": __("Rollback Started", 'patcherly'),
    "sa_drift_detected": __("SA Drift Detected", 'patcherly'),
    "sa_recovery": __("SA Recovery", 'patcherly'),
    "sa_role_change": __("SA Role Changed", 'patcherly'),
    "sa_status_change": __("SA Status Changed", 'patcherly'),
    "security_settings_updated": __("Security Settings", 'patcherly'),
    "settings_updated": __("Settings Updated", 'patcherly'),
    "soft_delete": __("Soft Delete", 'patcherly'),
    "soft_delete_cascade": __("Soft Delete Cascade", 'patcherly'),
    "source_changed": __("Stale Patch", 'patcherly'),
    "subscription_canceled": __("Subscription Canceled", 'patcherly'),
    "subscription_checkout_started": __("Checkout Started", 'patcherly'),
    "subscription_price_changed": __("Subscription Price Changed", 'patcherly'),
    "successful_login": __("Successful Login", 'patcherly'),
    "superadmin_soft_disabled": __("Superadmin Soft-Disabled", 'patcherly'),
    "support_portal_sso_mint": __("Support Portal SSO Mint", 'patcherly'),
    "suspicious_denorm_drift": __("Suspicious Denorm Drift", 'patcherly'),
    "sync_from_stripe_price": __("Price Synced From Stripe", 'patcherly'),
    "sync_from_stripe_product": __("Product Synced From Stripe", 'patcherly'),
    "target_activated": __("Site Activated", 'patcherly'),
    "target_created": __("Site Created", 'patcherly'),
    "target_deactivated": __("Site Deactivated", 'patcherly'),
    "target_deleted": __("Site Deleted", 'patcherly'),
    "target_entered_protection_mode_auto": __("Protection Mode Entered (Auto)", 'patcherly'),
    "target_entered_protection_mode_manual": __("Protection Mode Entered", 'patcherly'),
    "target_exclude_from_metrics": __("Site Excluded From Metrics", 'patcherly'),
    "target_flagged": __("Site Flagged", 'patcherly'),
    "target_lang_fw_auto_set": __("Site Language/Framework Auto-Set", 'patcherly'),
    "target_language_framework_review": __("Language/framework pair not on site list", 'patcherly'),
    "target_released_from_protection_mode_auto": __("Protection Mode Released (Auto)", 'patcherly'),
    "target_released_from_protection_mode_manual": __("Protection Mode Released", 'patcherly'),
    "target_unflagged": __("Site Unflagged", 'patcherly'),
    "target_updated": __("Site Updated", 'patcherly'),
    "tenant_activated": __("Workspace Activated", 'patcherly'),
    "tenant_created": __("Workspace Created", 'patcherly'),
    "tenant_deleted": __("Workspace Deleted", 'patcherly'),
    "tenant_physical_purge": __("Workspace Physically Purged", 'patcherly'),
    "tenant_suspended": __("Workspace Suspended", 'patcherly'),
    "tenant_totp_optional_updated": __("Workspace MFA Optional Updated", 'patcherly'),
    "tenant_updated": __("Workspace Updated", 'patcherly'),
    "token_refresh": __("Token Refresh", 'patcherly'),
    "totp_confirm_failed": __("TOTP Confirm Failed", 'patcherly'),
    "totp_disable_failed": __("TOTP Disable Failed", 'patcherly'),
    "totp_disabled": __("TOTP Disabled", 'patcherly'),
    "totp_enabled": __("TOTP Enabled", 'patcherly'),
    "totp_setup_failed": __("TOTP Setup Failed", 'patcherly'),
    "totp_setup_started": __("TOTP Setup Started", 'patcherly'),
    "trigger_rollback": __("Rollback Triggered", 'patcherly'),
    "unauthorized_access": __("Unauthorized Access", 'patcherly'),
    "unignore": __("Error Unignored", 'patcherly'),
    "update": __("Update", 'patcherly'),
    "update_entitlement_type": __("Entitlement Type Updated", 'patcherly'),
    "update_price": __("Price Updated", 'patcherly'),
    "update_product": __("Product Updated", 'patcherly'),
    "update_product_entitlements": __("Product Entitlements Updated", 'patcherly'),
    "upload_mongodb_backup_sftp": __("MongoDB Backup Uploaded (SFTP)", 'patcherly'),
    "user_created": __("User Created", 'patcherly'),
    "user_deleted": __("User Deleted", 'patcherly'),
    "user_soft_delete_restored": __("User Soft-Delete Restored", 'patcherly'),
    "user_updated": __("User Updated", 'patcherly'),
    "webhook_url_blocked_ssrf": __("Webhook URL Blocked (SSRF)", 'patcherly'),
    "workspace_invite_accepted": __("Workspace Invite Accepted", 'patcherly'),
    "workspace_invite_created": __("Workspace Invite Created", 'patcherly'),
    "workspace_invite_declined": __("Workspace Invite Declined", 'patcherly'),
    "workspace_invite_revoked": __("Workspace Invite Revoked", 'patcherly'),
    "workspace_left": __("Left Workspace", 'patcherly'),
    "workspace_member_permissions_updated": __("Member Permissions Updated", 'patcherly'),
    "workspace_member_removed": __("Workspace Member Removed", 'patcherly'),
    "workspace_switched": __("Workspace Switched", 'patcherly'),
  };

  var CATEGORY_LABELS = {
    "connector": __("Connector", 'patcherly'),
    "data_lifecycle": __("Data lifecycle", 'patcherly'),
    "email": __("Emails", 'patcherly'),
    "error_workflow": __("Error workflow", 'patcherly'),
    "security": __("Security", 'patcherly'),
    "system": __("System", 'patcherly'),
    "unknown": __("Unknown", 'patcherly'),
    "user_action": __("User actions", 'patcherly'),
  };

  var EVENT_VARIANT = {
    "access_denied": "warning",
    "acknowledge": "success",
    "activate_cascade": "accent",
    "add_language_framework": "success",
    "add_language_framework_requested": "info",
    "agent_deactivated": "warning",
    "agent_needs_reauth": "warning",
    "agent_presence_changed": "info",
    "ai_language_frameworks_update": "info",
    "ai_template_created": "success",
    "ai_template_deleted": "error",
    "ai_template_downloaded": "default",
    "ai_template_reset": "info",
    "ai_template_set_default": "warning",
    "ai_template_updated": "info",
    "analysis_completed": "success",
    "analysis_failed": "error",
    "analysis_materials_provided": "info",
    "analysis_rejected_no_file_path": "warning",
    "analysis_started": "accent",
    "analyze_async": "info",
    "anonymized_outcomes_purge": "warning",
    "anonymized_outcomes_purge_dry_run": "info",
    "approve": "success",
    "archive_price": "warning",
    "archive_product": "warning",
    "auth_email_delivery_failed": "error",
    "auto_analysis_toggled": "info",
    "auto_apply_blocked_connector_approve": "warning",
    "auto_apply_toggled": "info",
    "auto_ban_ip": "error",
    "auto_rotate": "teal",
    "backup_created": "teal",
    "batch_ingest_rejected": "error",
    "billing_misconfigured": "error",
    "billing_webhook_received": "teal",
    "broadcast_updated": "accent",
    "bulk_action": "info",
    "bulk_email_send": "purple",
    "bulk_email_test": "accent",
    "chat_integration_channel_updated": "info",
    "chat_integration_connected": "success",
    "chat_integration_delivery_failed": "error",
    "chat_integration_disconnected": "warning",
    "chat_integration_test_sent": "accent",
    "chat_webhook_settings_updated": "info",
    "checkout_session_verified": "success",
    "cleanup_mongodb_backups": "warning",
    "connector_initiated": "info",
    "connector_refused_suspicious_patch": "error",
    "connector_update_failed": "error",
    "connector_update_requested": "info",
    "connector_update_succeeded": "success",
    "context_refresh": "accent",
    "context_upload_rejected": "error",
    "context_uploaded": "success",
    "create": "success",
    "create_entitlement_type": "success",
    "create_mongodb_backup": "success",
    "create_price": "success",
    "create_product": "success",
    "deactivate_cascade": "warning",
    "delete_entitlement_type": "error",
    "delete_mongodb_backup": "error",
    "delete_price": "error",
    "deletion_mark_reconciled": "info",
    "deletion_scheduled": "warning",
    "disable": "warning",
    "dismiss": "warning",
    "email_failed": "error",
    "email_sent": "info",
    "email_unsubscribed": "info",
    "email_verified": "teal",
    "email_verify_failed": "error",
    "enable": "success",
    "error_deduplicated": "yellow",
    "error_deleted": "error",
    "error_ignored": "warning",
    "error_ingest_rejected": "error",
    "error_ingested": "blue",
    "error_suspicious_verdict_overridden": "warning",
    "error_unignored": "info",
    "errors_deleted_bulk": "error",
    "execute_tests": "accent",
    "failed_login": "error",
    "finalize_registration": "success",
    "fix_applied": "success",
    "fix_apply_dispatch_retried": "warning",
    "fix_apply_dispatched": "info",
    "fix_apply_redispatched": "accent",
    "fix_apply_step": "info",
    "fix_approved": "success",
    "fix_blocked": "warning",
    "fix_dismissed": "warning",
    "fix_failed": "error",
    "fix_marked_fixed": "success",
    "fix_rejected_patch": "warning",
    "fix_rollback": "warning",
    "full_database_reset": "error",
    "generate_tests": "accent",
    "get_backup_info": "blue",
    "github_app_connected": "success",
    "github_app_disconnected": "warning",
    "hard_delete": "error",
    "hard_delete_cascade": "error",
    "health_check": "info",
    "ignore": "warning",
    "import_stripe_price": "info",
    "import_stripe_product": "info",
    "ingest_contract_violation": "error",
    "ip_auto_banned": "error",
    "ip_unblocked": "success",
    "lifetime_forfeit": "warning",
    "lifetime_grant": "success",
    "lift_post_restore_maintenance": "success",
    "link_replaces": "info",
    "link_stripe_price": "info",
    "link_stripe_product": "info",
    "list_backups": "teal",
    "log_path_policy_violation": "warning",
    "login_critical_error": "error",
    "login_failed": "error",
    "login_locked_out": "error",
    "login_success": "success",
    "logout": "info",
    "low_confidence_approve_acknowledged": "warning",
    "manual_review_required": "warning",
    "mark_fixed": "success",
    "mcp_oauth_authorized": "teal",
    "mcp_oauth_session_expired": "warning",
    "mcp_policy_updated": "purple",
    "mcp_tool_denied": "warning",
    "mcp_tool_failed": "red",
    "mcp_tool_invoked": "blue",
    "metrics_rollup_recompute": "info",
    "mfa_enroll": "success",
    "mfa_recovery_code_failed": "error",
    "mfa_recovery_code_login": "warning",
    "mfa_recovery_codes_regenerate_failed": "error",
    "mfa_recovery_codes_regenerated": "success",
    "mfa_reset_by_admin": "warning",
    "mfa_reset_by_admin_denied": "error",
    "mfa_setup": "info",
    "mfa_verify": "info",
    "mfa_verify_failed": "error",
    "mfa_verify_success": "success",
    "mint_ingest_test_link": "accent",
    "notification_deleted": "warning",
    "notification_preferences_updated": "info",
    "notification_read": "info",
    "notifications_bulk_deleted": "warning",
    "notifications_read_all": "info",
    "oauth_device_approved": "success",
    "oauth_linked": "success",
    "oauth_refresh_reuse_detected": "error",
    "oauth_token_issued": "teal",
    "oauth_token_refreshed": "teal",
    "oauth_token_revoked": "warning",
    "oauth_tokens_revoked": "warning",
    "oauth_unlinked": "warning",
    "output_scan_fp_dismissed": "info",
    "owner_workspace_deleted": "error",
    "password_changed": "purple",
    "password_reset": "warning",
    "password_reset_failed": "error",
    "patch_quarantined_suspicious": "warning",
    "patch_quarantined_suspicious_refused": "error",
    "plan_downgrade_applied": "warning",
    "plan_limits_applied": "warning",
    "plan_migration_confirmed": "success",
    "plan_migration_declined": "warning",
    "post_apply_config_updated": "info",
    "post_apply_force_disabled": "warning",
    "post_apply_review_cleared": "success",
    "post_apply_toggled": "info",
    "post_restore_enable_maintenance": "warning",
    "post_restore_reset_superadmin_mfa": "warning",
    "post_restore_run_checks": "info",
    "post_restore_sync_billing": "info",
    "privilege_escalation": "error",
    "privilege_escalation_attempt": "error",
    "prompt_injection_output_scan_shadow": "warning",
    "push_pending_price_to_stripe": "info",
    "rate_limit_exceeded": "warning",
    "registration_critical_error": "error",
    "registration_field_created": "success",
    "registration_field_deleted": "error",
    "registration_field_updated": "info",
    "registration_fields_reordered": "info",
    "reject_patch": "warning",
    "reorder_product_plans": "info",
    "report_test_results": "success",
    "rescue_ping": "warning",
    "reseed_entitlement_types_from_schema": "warning",
    "reset": "warning",
    "restore_database": "warning",
    "retry_apply": "success",
    "rollback_completed": "success",
    "rollback_failed": "error",
    "rollback_initiated": "warning",
    "sa_drift_detected": "warning",
    "sa_recovery": "warning",
    "sa_role_change": "warning",
    "sa_status_change": "warning",
    "security_settings_updated": "purple",
    "settings_updated": "info",
    "soft_delete": "warning",
    "soft_delete_cascade": "error",
    "source_changed": "warning",
    "subscription_canceled": "warning",
    "subscription_checkout_started": "info",
    "subscription_price_changed": "info",
    "successful_login": "success",
    "superadmin_soft_disabled": "error",
    "support_portal_sso_mint": "info",
    "suspicious_denorm_drift": "warning",
    "sync_from_stripe_price": "info",
    "sync_from_stripe_product": "info",
    "target_activated": "green",
    "target_created": "success",
    "target_deactivated": "yellow",
    "target_deleted": "error",
    "target_entered_protection_mode_auto": "warning",
    "target_entered_protection_mode_manual": "warning",
    "target_exclude_from_metrics": "info",
    "target_flagged": "warning",
    "target_lang_fw_auto_set": "info",
    "target_language_framework_review": "warning",
    "target_released_from_protection_mode_auto": "success",
    "target_released_from_protection_mode_manual": "success",
    "target_unflagged": "info",
    "target_updated": "info",
    "tenant_activated": "green",
    "tenant_created": "success",
    "tenant_deleted": "error",
    "tenant_physical_purge": "error",
    "tenant_suspended": "warning",
    "tenant_totp_optional_updated": "info",
    "tenant_updated": "blue",
    "token_refresh": "teal",
    "totp_confirm_failed": "error",
    "totp_disable_failed": "error",
    "totp_disabled": "warning",
    "totp_enabled": "success",
    "totp_setup_failed": "error",
    "totp_setup_started": "info",
    "trigger_rollback": "warning",
    "unauthorized_access": "error",
    "unignore": "info",
    "update": "info",
    "update_entitlement_type": "info",
    "update_price": "info",
    "update_product": "info",
    "update_product_entitlements": "info",
    "upload_mongodb_backup_sftp": "success",
    "user_created": "success",
    "user_deleted": "error",
    "user_soft_delete_restored": "success",
    "user_updated": "info",
    "webhook_url_blocked_ssrf": "error",
    "workspace_invite_accepted": "success",
    "workspace_invite_created": "info",
    "workspace_invite_declined": "warning",
    "workspace_invite_revoked": "warning",
    "workspace_left": "info",
    "workspace_member_permissions_updated": "info",
    "workspace_member_removed": "warning",
    "workspace_switched": "info",
  };

  var ACTOR_VARIANT = {
    "agent": "teal",
    "connector": "default",
    "superadmin": "warning",
    "system": "default",
    "tenant_admin": "info",
    "unknown": "default",
    "user": "info",
  };
/* END GENERATED_AUDIT_DISPLAY */

  function escHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function titleCase(slug) {
    return String(slug || '')
      .split('_')
      .filter(Boolean)
      .map(function (w) { return w.charAt(0).toUpperCase() + w.slice(1).toLowerCase(); })
      .join(' ');
  }

  function metaBool(val) {
    if (val === true || val === 'true') return true;
    if (val === false || val === 'false') return false;
    return null;
  }

  function mergeAuditMeta(ev) {
    var out = {};
    var md = ev && ev.metadata;
    var m = ev && ev.meta;
    if (md && typeof md === 'object' && !Array.isArray(md)) {
      Object.keys(md).forEach(function (k) { out[k] = md[k]; });
    }
    if (m && typeof m === 'object' && !Array.isArray(m)) {
      Object.keys(m).forEach(function (k) { out[k] = m[k]; });
    }
    return out;
  }

  var APPLY_DISPATCH_EVENTS = {
    fix_apply_dispatched: true,
    fix_apply_dispatch_retried: true,
    fix_apply_redispatched: true
  };

  function isApplyDispatchFailed(ev) {
    if (!ev || typeof ev !== 'object') return false;
    var eventType = String(ev.event_type || ev.action || '');
    var meta = mergeAuditMeta(ev);
    if (eventType === 'fix_apply_redispatched' && metaBool(meta.ping_ok) === false) {
      return true;
    }
    if (!APPLY_DISPATCH_EVENTS[eventType]) return false;
    return metaBool(meta.apply_dispatch_ok) === false;
  }

  function getApplyDispatchFailedLabel(eventType) {
    if (eventType === 'fix_apply_dispatch_retried') return __('Apply dispatch retry failed', 'patcherly');
    if (eventType === 'fix_apply_redispatched') return __('Apply re-dispatch failed', 'patcherly');
    return __('Apply dispatch failed', 'patcherly');
  }

  function getAuditEventLabel(ev) {
    var eventType = '';
    if (ev && typeof ev === 'object') {
      eventType = String(ev.event_type || ev.action || '');
      if (isApplyDispatchFailed(ev)) return getApplyDispatchFailedLabel(eventType);
      return getEventLabel(eventType);
    }
    return getEventLabel(ev);
  }

  function getEventVariantForEvent(ev) {
    var eventType = '';
    if (ev && typeof ev === 'object') {
      eventType = String(ev.event_type || ev.action || '');
      if (isApplyDispatchFailed(ev)) return 'error';
      return getEventVariant(eventType);
    }
    return getEventVariant(ev);
  }

  function getEventLabel(eventType) {
    if (!eventType) return __('Unknown', 'patcherly');
    return EVENT_LABELS[eventType] || titleCase(eventType);
  }

  function getCategoryLabel(category) {
    if (category === 'user') return CATEGORY_LABELS.user_action;
    if (!category) return __('Unknown', 'patcherly');
    return CATEGORY_LABELS[category] || titleCase(category);
  }

  function getEventVariant(eventType) {
    return EVENT_VARIANT[eventType] || 'default';
  }

  function getCategoryVariant(category) {
    if (category === 'security') return 'warning';
    if (category === 'user_action' || category === 'user') return 'info';
    if (category === 'email') return 'info';
    if (category === 'error_workflow') return 'accent';
    return 'default';
  }

  function eventBadgeHtml(evOrType) {
    var eventType = '';
    if (evOrType && typeof evOrType === 'object') {
      eventType = String(evOrType.event_type || evOrType.action || '');
    } else {
      eventType = String(evOrType || '');
    }
    if (!eventType) return '<span class="patcherly-muted"> - </span>';
    var label = getAuditEventLabel(evOrType);
    var variant = getEventVariantForEvent(evOrType);
    return '<span class="patcherly-audit-badge patcherly-audit-event-badge patcherly-audit-tone-' + escHtml(variant) + '">'
      + escHtml(label)
      + '</span>';
  }

  function categoryBadgeHtml(category) {
    if (!category) return '<span class="patcherly-muted"> - </span>';
    var variant = getCategoryVariant(category);
    return '<span class="patcherly-audit-badge patcherly-audit-cat-badge patcherly-audit-cat-' + escHtml(variant) + '">'
      + escHtml(getCategoryLabel(category))
      + '</span>';
  }

  // Accepts either an audit event object (with server-resolved actor_display /
  // actor_type) or a bare actor string (backward compatible).
  function isSuperadminRole(role) {
    return role === 'superadmin';
  }

  function isTenantAdminRole(role) {
    return role === 'tenant_admin' || role === 'admin';
  }

  function actorWithPrefix(label, text) {
    return text && text !== label ? label + ' · ' + text : label;
  }

  function resolveActorKind(evOrActor) {
    var display = '', type = '', actor = '', role = '';
    if (evOrActor && typeof evOrActor === 'object') {
      display = evOrActor.actor_display != null ? String(evOrActor.actor_display).trim() : '';
      type = evOrActor.actor_type != null ? String(evOrActor.actor_type).trim() : '';
      actor = evOrActor.actor != null ? String(evOrActor.actor).trim() : '';
      role = evOrActor.actor_role != null ? String(evOrActor.actor_role).trim() : '';
    } else {
      actor = evOrActor != null ? String(evOrActor).trim() : '';
    }

    if (type) {
      if (type === 'system') return { kind: 'system', text: display || __('System', 'patcherly') };
      if (type === 'connector') return { kind: 'connector', text: display || __('Connector', 'patcherly') };
      if (type === 'agent') return { kind: 'agent', text: display || __('Agent', 'patcherly') };
      if (type === 'support') return { kind: 'system', text: display || __('Patcherly Support', 'patcherly') };
      if (type === 'unknown') return { kind: 'unknown', text: '' };
      if (type === 'user') {
        var userText = display || actor || __('User', 'patcherly');
        if (isSuperadminRole(role)) return { kind: 'superadmin', text: userText };
        if (isTenantAdminRole(role)) return { kind: 'tenant_admin', text: userText };
        return { kind: 'user', text: userText };
      }
    }

    if (!actor || actor === 'system' || actor === 'api') return { kind: 'system', text: __('System', 'patcherly') };
    if (actor === 'connector') return { kind: 'connector', text: __('Connector', 'patcherly') };
    return { kind: 'user', text: display || actor };
  }

  function actorBadgeHtml(kind, text, i18n) {
    var variant = ACTOR_VARIANT[kind] || ACTOR_VARIANT.unknown || 'default';
    var badgeText = text;
    if (kind === 'system') {
      badgeText = i18n.auditActorSystem || 'System';
    } else if (kind === 'connector') {
      badgeText = i18n.auditActorConnector || 'Connector';
    } else if (kind === 'superadmin') {
      badgeText = actorWithPrefix(i18n.auditActorSuperadmin || 'Superadmin', text);
    } else if (kind === 'tenant_admin') {
      badgeText = actorWithPrefix(i18n.auditActorTenantAdmin || 'Workspace admin', text);
    } else if (kind === 'agent') {
      badgeText = text || __('Agent', 'patcherly');
    }
    if (!badgeText) return '<span class="patcherly-muted"> - </span>';
    return '<span class="patcherly-audit-badge patcherly-audit-cat-badge patcherly-audit-cat-' + escHtml(variant) + '" title="'
      + escHtml(text || badgeText) + '">' + escHtml(badgeText) + '</span>';
  }

  function formatActor(evOrActor, i18n) {
    i18n = i18n || {};
    var resolved = resolveActorKind(evOrActor);
    if (resolved.kind === 'unknown') {
      return '<span class="patcherly-muted"> - </span>';
    }
    return actorBadgeHtml(resolved.kind, resolved.text, i18n);
  }

  function resolveDashboardBase(ctx) {
    ctx = ctx || {};
    if (ctx.metrics_dashboard_url) {
      return String(ctx.metrics_dashboard_url).replace(/\/metrics.*$/, '').replace(/\/+$/, '');
    }
    if (ctx.dashboardUrl) {
      return String(ctx.dashboardUrl).replace(/\/+$/, '');
    }
    return '';
  }

  function buildActionUrl(ev, ctx) {
    ev = ev || {};
    ctx = ctx || {};
    var dash = resolveDashboardBase(ctx);
    if (!dash) return '';

    var et = String(ev.event_type || '');
    var errorId = ev.error_id || (ev.object_type === 'error' && ev.object_id ? ev.object_id : '');
    if (errorId) {
      return dash + '/errors?error=' + encodeURIComponent(String(errorId)) + '&view=history';
    }

    if (/^target_/.test(et) || et === 'context_refresh' || et === 'connector_initiated') {
      var tid = ev.target_id != null && String(ev.target_id) !== '' ? ev.target_id : ctx.target_id;
      if (tid != null && String(tid) !== '') {
        if (ctx.targets_focus_url) return String(ctx.targets_focus_url);
        return dash + '/targets?focus=' + encodeURIComponent(String(tid));
      }
    }

    if (/^oauth_/.test(et) || et === 'token_refresh') {
      if (ctx.audit_dashboard_url) return String(ctx.audit_dashboard_url);
      if (ctx.auditDashboardUrl) return String(ctx.auditDashboardUrl);
    }

    if (ev.audit_id) {
      if (ctx.audit_dashboard_url) return String(ctx.audit_dashboard_url);
      if (ctx.auditDashboardUrl) return String(ctx.auditDashboardUrl);
    }

    return '';
  }

  function eyeIconSvg() {
    return '<svg class="patcherly-audit-action__icon" xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>';
  }

  function actionCellHtml(ev, ctx, i18n) {
    var url = buildActionUrl(ev, ctx);
    if (!url) {
      return '<span class="patcherly-muted"> - </span>';
    }
    var title = (i18n && i18n.auditViewInDashboard) ? i18n.auditViewInDashboard : 'View in dashboard';
    return '<a class="patcherly-audit-action" href="' + escHtml(url) + '" target="_blank" rel="noopener noreferrer" title="'
      + escHtml(title) + '" aria-label="' + escHtml(title) + '">' + eyeIconSvg() + '</a>';
  }

  global.PatcherlyAuditFormat = {
    getEventLabel: getEventLabel,
    getAuditEventLabel: getAuditEventLabel,
    isApplyDispatchFailed: isApplyDispatchFailed,
    getCategoryLabel: getCategoryLabel,
    eventBadgeHtml: eventBadgeHtml,
    categoryBadgeHtml: categoryBadgeHtml,
    formatActor: formatActor,
    buildActionUrl: buildActionUrl,
    actionCellHtml: actionCellHtml
  };
})(typeof window !== 'undefined' ? window : this);
