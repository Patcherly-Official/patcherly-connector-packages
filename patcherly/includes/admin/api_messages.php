<?php
/**
 * Translations for messages that reach wp-admin as fixed English text: from the Patcherly API
 * and from the connector's own apply code, whose results are also sent to the API (which reads
 * them), so they stay English there and are translated only when shown.
 *
 * The keys must match the source text exactly: server/app (named above each group) and
 * includes/apply. A text that is not listed is shown as it came.
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!function_exists('patcherly_api_message_catalog')) {
    /**
     * English text => translated text. `%s` stands for a value (id, path, status, another message).
     *
     * @return array<string, string>
     */
    function patcherly_api_message_catalog(): array {
        static $catalog = null;
        if ($catalog !== null) {
            return $catalog;
        }
        // phpcs:disable WordPress.WP.I18n.MissingTranslatorsComment -- `%s` is explained in the docblock.
        $catalog = [
            // services/apply_failure.py
            'Patcherly could not reach your site to apply the patch.' => __('Patcherly could not reach your site to apply the patch.', 'patcherly'),
            'Check that the site is online and that no firewall blocks Patcherly. Then open the error and click Retry Patch.' => __('Check that the site is online and that no firewall blocks Patcherly. Then open the error and click Retry Patch.', 'patcherly'),
            'The Patcherly connector on your site is not connected, so it could not receive the patch.' => __('The Patcherly connector on your site is not connected, so it could not receive the patch.', 'patcherly'),
            'Reconnect the site from the Sites page. Then open the error and click Retry Patch.' => __('Reconnect the site from the Sites page. Then open the error and click Retry Patch.', 'patcherly'),
            'Your site received the request but did not report back that the patch was applied.' => __('Your site received the request but did not report back that the patch was applied.', 'patcherly'),
            'Check that the site and its Patcherly connector are running. Then open the error and click Retry Patch.' => __('Check that the site and its Patcherly connector are running. Then open the error and click Retry Patch.', 'patcherly'),
            'The connector was busy with another patch.' => __('The connector was busy with another patch.', 'patcherly'),
            'Wait until the other patch is done. Then open the error and click Retry Patch.' => __('Wait until the other patch is done. Then open the error and click Retry Patch.', 'patcherly'),
            'The file was locked by another patch.' => __('The file was locked by another patch.', 'patcherly'),
            'Check that no other patch is running on this site. Then open the error and click Retry Patch.' => __('Check that no other patch is running on this site. Then open the error and click Retry Patch.', 'patcherly'),
            'The backup that Patcherly takes before every change could not be created, so nothing was changed.' => __('The backup that Patcherly takes before every change could not be created, so nothing was changed.', 'patcherly'),
            'Check that the disk is not full and that the site may write to its Patcherly backup folder. Then open the error and click Retry Patch.' => __('Check that the disk is not full and that the site may write to its Patcherly backup folder. Then open the error and click Retry Patch.', 'patcherly'),
            'Your site could not verify that the patch came from Patcherly, so it refused it.' => __('Your site could not verify that the patch came from Patcherly, so it refused it.', 'patcherly'),
            'Check that the server\'s clock is right. If it is, reconnect the site from the Sites page. Then open the error and click Retry Patch.' => __('Check that the server\'s clock is right. If it is, reconnect the site from the Sites page. Then open the error and click Retry Patch.', 'patcherly'),
            'The site is not allowed to write to the file.' => __('The site is not allowed to write to the file.', 'patcherly'),
            'On a WordPress site, open Patcherly > Errors in wp-admin and click Retry Patch there: some hosts allow changes to PHP files only while an administrator is logged in. If that fails too, or on any other site, let the web server write to the file (permissions or owner) and click Retry Patch.' => __('On a WordPress site, open Patcherly > Errors in wp-admin and click Retry Patch there: some hosts allow changes to PHP files only while an administrator is logged in. If that fails too, or on any other site, let the web server write to the file (permissions or owner) and click Retry Patch.', 'patcherly'),
            'The file is in a folder that Patcherly may not change on this site.' => __('The file is in a folder that Patcherly may not change on this site.', 'patcherly'),
            'If Patcherly should change it, remove the folder from the site\'s excluded paths and click Retry Patch. Otherwise copy the change from the patch into the file yourself.' => __('If Patcherly should change it, remove the folder from the site\'s excluded paths and click Retry Patch. Otherwise copy the change from the patch into the file yourself.', 'patcherly'),
            'The file that the patch changes is no longer on the site. It was probably moved or removed.' => __('The file that the patch changes is no longer on the site. It was probably moved or removed.', 'patcherly'),
            'If the file is gone for good, hide the error. If it should be there, restore it and click Retry Patch.' => __('If the file is gone for good, hide the error. If it should be there, restore it and click Retry Patch.', 'patcherly'),
            'The patched code did not pass the syntax check, so the original code was kept.' => __('The patched code did not pass the syntax check, so the original code was kept.', 'patcherly'),
            'Open the error and click Re-analyze to get a new patch. Retrying this one would fail again.' => __('Open the error and click Re-analyze to get a new patch. Retrying this one would fail again.', 'patcherly'),
            'The connector could not read the patch, so nothing was changed.' => __('The connector could not read the patch, so nothing was changed.', 'patcherly'),
            'The patch does not say which file to change, so nothing was changed.' => __('The patch does not say which file to change, so nothing was changed.', 'patcherly'),
            'The patch names a file that the connector could not find inside your WordPress folder, so nothing was changed.' => __('The patch names a file that the connector could not find inside your WordPress folder, so nothing was changed.', 'patcherly'),
            'The patch does not match the code it was written for, so nothing was changed.' => __('The patch does not match the code it was written for, so nothing was changed.', 'patcherly'),
            'The patch was flagged as unsafe, so your site refused it.' => __('The patch was flagged as unsafe, so your site refused it.', 'patcherly'),
            'Open the error and read the safety warning before you do anything else with this patch.' => __('Open the error and read the safety warning before you do anything else with this patch.', 'patcherly'),
            'The GitHub pull request with the patch was closed without being merged.' => __('The GitHub pull request with the patch was closed without being merged.', 'patcherly'),
            'If you still want the patch, open the error and click Retry Patch to open the pull request again.' => __('If you still want the patch, open the error and click Retry Patch to open the pull request again.', 'patcherly'),
            'The patch failed halfway and the original files could not be put back.' => __('The patch failed halfway and the original files could not be put back.', 'patcherly'),
            'Check the site now. Restore the files from the backup named in the error\'s details or from your own backup.' => __('Check the site now. Restore the files from the backup named in the error\'s details or from your own backup.', 'patcherly'),
            'The patch was stopped with the message shown above.' => __('The patch was stopped with the message shown above.', 'patcherly'),
            'Solve what the message describes and click Retry Patch. If it does not tell you enough, copy the change from the patch into the file yourself or contact support.' => __('Solve what the message describes and click Retry Patch. If it does not tell you enough, copy the change from the patch into the file yourself or contact support.', 'patcherly'),
            // core/tenant_safe_analysis_copy.py
            'Analysis finished but could not gather enough source context to propose a patch. When Patcherly lists the needed files, use Provide materials to paste them and continue.' => __('Analysis finished but could not gather enough source context to propose a patch. When Patcherly lists the needed files, use Provide materials to paste them and continue.', 'patcherly'),
            'Analysis finished without a safe patch proposal. You can mark the error fixed or delete it.' => __('Analysis finished without a safe patch proposal. You can mark the error fixed or delete it.', 'patcherly'),
            'Analysis finished without a draft patch. You can mark the error fixed or delete it.' => __('Analysis finished without a draft patch. You can mark the error fixed or delete it.', 'patcherly'),
            'Could not read the error file on the site. Confirm it exists under the app root the connector can access and is readable.' => __('Could not read the error file on the site. Confirm it exists under the app root the connector can access and is readable.', 'patcherly'),
            'AI analysis was skipped: the log has no stacktrace and the failing line throws this error on purpose, so the cause is not visible. If it happens again with a stacktrace, it returns to Pending.' => __('AI analysis was skipped: the log has no stacktrace and the failing line throws this error on purpose, so the cause is not visible. If it happens again with a stacktrace, it returns to Pending.', 'patcherly'),
            'Analysis could not start because required workspace context was missing.' => __('Analysis could not start because required workspace context was missing.', 'patcherly'),
            'Analysis was blocked by your plan or usage limits. Check billing and fix quotas.' => __('Analysis was blocked by your plan or usage limits. Check billing and fix quotas.', 'patcherly'),
            'The AI provider returned an error. Try again shortly.' => __('The AI provider returned an error. Try again shortly.', 'patcherly'),
            'The AI provider rate-limited this analysis. A retry may be scheduled automatically.' => __('The AI provider rate-limited this analysis. A retry may be scheduled automatically.', 'patcherly'),
            'The AI gateway was temporarily unavailable. A retry may be scheduled automatically.' => __('The AI gateway was temporarily unavailable. A retry may be scheduled automatically.', 'patcherly'),
            'AI analysis is temporarily unavailable on the platform. Retry later or contact support.' => __('AI analysis is temporarily unavailable on the platform. Retry later or contact support.', 'patcherly'),
            'Your custom AI provider quota was exhausted. Check your AI keys and provider billing.' => __('Your custom AI provider quota was exhausted. Check your AI keys and provider billing.', 'patcherly'),
            'AI provider configuration is incomplete. Check AI settings or keys for this workspace.' => __('AI provider configuration is incomplete. Check AI settings or keys for this workspace.', 'patcherly'),
            'Analysis failed for an unexpected reason. You can retry from the Errors page.' => __('Analysis failed for an unexpected reason. You can retry from the Errors page.', 'patcherly'),
            'Analysis could not complete. You can retry from the Errors page.' => __('Analysis could not complete. You can retry from the Errors page.', 'patcherly'),
            'Still no patch after your materials. Analysis ran again with what you provided but could not propose a draft. You can mark the error fixed or delete it.' => __('Still no patch after your materials. Analysis ran again with what you provided but could not propose a draft. You can mark the error fixed or delete it.', 'patcherly'),
            // core/error_cause_class.py
            'Looks like a database schema mismatch (missing column or table). Patcherly does not access nor should fix database schemas; use the log & analysis provided to diagnose and fix the issue manually.' => __('Looks like a database schema mismatch (missing column or table). Patcherly does not access nor should fix database schemas; use the log & analysis provided to diagnose and fix the issue manually.', 'patcherly'),
            'Looks like a database connection failure. Check DB host, credentials, and network.' => __('Looks like a database connection failure. Check DB host, credentials, and network.', 'patcherly'),
            'Looks like a disk or filesystem problem (full disk or read-only mount).' => __('Looks like a disk or filesystem problem (full disk or read-only mount).', 'patcherly'),
            'Looks like out-of-memory or memory exhaustion (limit hit, allocation failure, or a leak). Patcherly does not fix memory issues; raise the server memory limit or fix what is exhausting memory resources.' => __('Looks like out-of-memory or memory exhaustion (limit hit, allocation failure, or a leak). Patcherly does not fix memory issues; raise the server memory limit or fix what is exhausting memory resources.', 'patcherly'),
            'Looks like a max execution / request timeout. Raise limits or optimize the slow path.' => __('Looks like a max execution / request timeout. Raise limits or optimize the slow path.', 'patcherly'),
            'Monitoring path rule' => __('Monitoring path rule', 'patcherly'),
            'Patch path rule' => __('Patch path rule', 'patcherly'),
            'Memory / out of memory' => __('Memory / out of memory', 'patcherly'),
            // api/routers/errors.py, services/error_lifecycle.py, core/error_workflow_guards.py, core/entitlements.py, core/ai_cost_visibility.py
            'Auto-analysis is not enabled for this target' => __('Auto-analysis is not enabled for this target', 'patcherly'),
            'Cannot analyze error with status \'%s\'' => __('Cannot analyze error with status \'%s\'', 'patcherly'),
            'No analysis available' => __('No analysis available', 'patcherly'),
            'Error not found' => __('Error not found', 'patcherly'),
            'Target not found' => __('Target not found', 'patcherly'),
            'Not found' => __('Not found', 'patcherly'),
            'Unauthorized' => __('Unauthorized', 'patcherly'),
            'Not permitted to access this error' => __('Not permitted to access this error', 'patcherly'),
            'Internal server error' => __('Internal server error', 'patcherly'),
            'Invalid state transition' => __('Invalid state transition', 'patcherly'),
            'This patch is quarantined because the error log contained prompt-injection markers. Approval is refused. Review the raw log; if benign, confirm via suspicious/confirm (superadmin) or Mark as manually patched / apply by hand.' => __('This patch is quarantined because the error log contained prompt-injection markers. Approval is refused. Review the raw log; if benign, confirm via suspicious/confirm (superadmin) or Mark as manually patched / apply by hand.', 'patcherly'),
            'Cannot delete a successfully patched error. Use Hide Error & Ignore to remove it from your list; older rows are pruned automatically by audit retention.' => __('Cannot delete a successfully patched error. Use Hide Error & Ignore to remove it from your list; older rows are pruned automatically by audit retention.', 'patcherly'),
            'Cannot delete an error after a patch apply attempt. Use Hide Error & Ignore to remove it from your list; older rows are pruned automatically by audit retention.' => __('Cannot delete an error after a patch apply attempt. Use Hide Error & Ignore to remove it from your list; older rows are pruned automatically by audit retention.', 'patcherly'),
            'Cannot delete an error while apply or rollback is in progress. Use Hide Error & Ignore for noise, or wait for the workflow to finish.' => __('Cannot delete an error while apply or rollback is in progress. Use Hide Error & Ignore for noise, or wait for the workflow to finish.', 'patcherly'),
            'Reject patch is only available after analysis produced a fix proposal. Use Hide & Ignore or Delete for pre-analysis errors.' => __('Reject patch is only available after analysis produced a fix proposal. Use Hide & Ignore or Delete for pre-analysis errors.', 'patcherly'),
            'Approve fix is only available after analysis produced a fix proposal. Use Analyze with AI first, or Hide & Ignore / Delete for pre-analysis errors.' => __('Approve fix is only available after analysis produced a fix proposal. Use Analyze with AI first, or Hide & Ignore / Delete for pre-analysis errors.', 'patcherly'),
            'Hide Error & Ignore is not available after analysis. Use Reject patch or Mark as manually fixed instead.' => __('Hide Error & Ignore is not available after analysis. Use Reject patch or Mark as manually fixed instead.', 'patcherly'),
            'Hide Error & Ignore is not available while apply or rollback is in progress. Wait for the workflow to finish or use Rollback.' => __('Hide Error & Ignore is not available while apply or rollback is in progress. Wait for the workflow to finish or use Rollback.', 'patcherly'),
            'Hide Error & Ignore is not available for successfully patched errors.' => __('Hide Error & Ignore is not available for successfully patched errors.', 'patcherly'),
            'Hide Error & Ignore is not available for rolled-back errors. Use Mark as manually fixed or Delete.' => __('Hide Error & Ignore is not available for rolled-back errors. Use Mark as manually fixed or Delete.', 'patcherly'),
            'Hide Error & Ignore is not available for Analyzed errors (Insufficient context, Not patchable, Bad patch, or Source changed). Use Mark as manually fixed or Delete.' => __('Hide Error & Ignore is not available for Analyzed errors (Insufficient context, Not patchable, Bad patch, or Source changed). Use Mark as manually fixed or Delete.', 'patcherly'),
            'Hide Error & Ignore is not available for this error status. Use Reject patch or Mark as manually fixed when a fix proposal exists.' => __('Hide Error & Ignore is not available for this error status. Use Reject patch or Mark as manually fixed when a fix proposal exists.', 'patcherly'),
            'Trial expired; upgrade to continue using analysis and fixes.' => __('Trial expired; upgrade to continue using analysis and fixes.', 'patcherly'),
            'Personal plan includes one complimentary AI fix. Upgrade to Core or Pro for more automated fixes.' => __('Personal plan includes one complimentary AI fix. Upgrade to Core or Pro for more automated fixes.', 'patcherly'),
            'Monthly quota reached for %s' => __('Monthly quota reached for %s', 'patcherly'),
            'System AI budget reached. AI analyses on free plans are paused until the next calendar month — upgrade to a paid plan or contact your administrator.' => __('System AI budget reached. AI analyses on free plans are paused until the next calendar month — upgrade to a paid plan or contact your administrator.', 'patcherly'),
            'Monthly AI spend cap reached. Upgrade your plan or wait for the next billing period.' => __('Monthly AI spend cap reached. Upgrade your plan or wait for the next billing period.', 'patcherly'),
            // services/approval_service.py, services/github_pr_delivery.py, services/pipeline.py, services/patch_efficacy.py
            'No analysis fix available to apply' => __('No analysis fix available to apply', 'patcherly'),
            'This patch would replace a hidden secret in your file with a placeholder, so it cannot be applied. Reject the patch or mark the error as manually fixed.' => __('This patch would replace a hidden secret in your file with a placeholder, so it cannot be applied. Reject the patch or mark the error as manually fixed.', 'patcherly'),
            'Cannot unignore an error that is not currently ignored. Current status: %s' => __('Cannot unignore an error that is not currently ignored. Current status: %s', 'patcherly'),
            'retry-apply requires status approved or failed (current: %s)' => __('retry-apply requires status approved or failed (current: %s)', 'patcherly'),
            'Patch would overwrite a hidden secret with a placeholder' => __('Patch would overwrite a hidden secret with a placeholder', 'patcherly'),
            'Patch safety sanitizer unavailable - manual review required' => __('Patch safety sanitizer unavailable - manual review required', 'patcherly'),
            'Patch may modify redacted sensitive data: %s' => __('Patch may modify redacted sensitive data: %s', 'patcherly'),
            'Could not verify patch safety - manual review required' => __('Could not verify patch safety - manual review required', 'patcherly'),
            'Repo Pull Requests requires a plan with the repo_pr plan feature.' => __('Repo Pull Requests requires a plan with the repo_pr plan feature.', 'patcherly'),
            'Turn off Dry-run before using PR delivery modes.' => __('Turn off Dry-run before using PR delivery modes.', 'patcherly'),
            'Link a GitHub repository and base branch on the site before opening a PR.' => __('Link a GitHub repository and base branch on the site before opening a PR.', 'patcherly'),
            'Install the Patcherly GitHub App on this workspace first.' => __('Install the Patcherly GitHub App on this workspace first.', 'patcherly'),
            'Too many GitHub PR opens for this workspace; try again later.' => __('Too many GitHub PR opens for this workspace; try again later.', 'patcherly'),
            'An earlier patch for this error was applied, but the same error came back.' => __('An earlier patch for this error was applied, but the same error came back.', 'patcherly'),
            'An earlier patch for this error was applied, but the file no longer has it. An update, a deploy or a restore may have replaced the file, or the site may not be able to write to it.' => __('An earlier patch for this error was applied, but the file no longer has it. An update, a deploy or a restore may have replaced the file, or the site may not be able to write to it.', 'patcherly'),
            'Quarantined: prompt-injection markers detected in error context — %s' => __('Quarantined: prompt-injection markers detected in error context — %s', 'patcherly'),
            // services/apply_dispatch.py (the Cloudflare messages stay English: the scripts look for that word)
            'connector not connected — open Targets and use Auto-Reconnect' => __('connector not connected — open Targets and use Auto-Reconnect', 'patcherly'),
            'rescue ping failed or unreachable' => __('rescue ping failed or unreachable', 'patcherly'),
            // api/routers/context.py, api/routers/log_paths.py
            'No context uploaded yet for this target' => __('No context uploaded yet for this target', 'patcherly'),
            'No context available for this target' => __('No context available for this target', 'patcherly'),
            'At most %s custom log paths allowed per target' => __('At most %s custom log paths allowed per target', 'patcherly'),
            // The connector's own apply code: patcherly.php, includes/apply, rescue
            'Connector refused to apply: server marked this patch as suspicious' => __('Connector refused to apply: server marked this patch as suspicious', 'patcherly'),
            'Fix payload does not reference any files to backup and apply.' => __('Fix payload does not reference any files to backup and apply.', 'patcherly'),
            'Unsupported patch format: %s' => __('Unsupported patch format: %s', 'patcherly'),
            'Refusing to apply patch to excluded path: %s' => __('Refusing to apply patch to excluded path: %s', 'patcherly'),
            'Failed to apply patch to %s: %s' => __('Failed to apply patch to %s: %s', 'patcherly'),
            'Failed to create backup: %s' => __('Failed to create backup: %s', 'patcherly'),
            'Syntax validation failed: %s' => __('Syntax validation failed: %s', 'patcherly'),
            'Exception during fix application: %s' => __('Exception during fix application: %s', 'patcherly'),
            'File path is not safe (outside WordPress root)' => __('File path is not safe (outside WordPress root)', 'patcherly'),
            'Cannot apply patch: %s' => __('Cannot apply patch: %s', 'patcherly'),
            'Error applying patch: %s' => __('Error applying patch: %s', 'patcherly'),
            'The site cannot write to %s. Check the file\'s permissions or owner, then retry the fix.' => __('The site cannot write to %s. Check the file\'s permissions or owner, then retry the fix.', 'patcherly'),
            'The site cannot write to %s. Some hosts, such as WP Engine, allow it only while an administrator is logged in: use Retry Patch in wp-admin.' => __('The site cannot write to %s. Some hosts, such as WP Engine, allow it only while an administrator is logged in: use Retry Patch in wp-admin.', 'patcherly'),
            'File does not exist and patch contains deletions' => __('File does not exist and patch contains deletions', 'patcherly'),
            'Cannot read file' => __('Cannot read file', 'patcherly'),
            'Hunk %s: %s' => __('Hunk %s: %s', 'patcherly'),
            'Context mismatch at line %s' => __('Context mismatch at line %s', 'patcherly'),
            'Hunk starts at line %s but file has only %s lines' => __('Hunk starts at line %s but file has only %s lines', 'patcherly'),
            'Autowrite disabled' => __('Autowrite disabled', 'patcherly'),
            'DISALLOW_FILE_MODS' => __('WordPress is set to block file changes on this site (DISALLOW_FILE_MODS).', 'patcherly'),
            'wp-config.php not writable' => __('wp-config.php not writable', 'patcherly'),
            'Write failed' => __('Write failed', 'patcherly'),
            'DISALLOW_FILE_MODS prevents MU install' => __('WordPress is set to block file changes on this site (DISALLOW_FILE_MODS).', 'patcherly'),
            'Rescue source file missing' => __('Rescue source file missing', 'patcherly'),
            'Rescue MU-plugin path is not writable (check permissions on wp-content/mu-plugins/000-patcherly-rescue.php)' => __('Rescue MU-plugin path is not writable (check permissions on wp-content/mu-plugins/000-patcherly-rescue.php)', 'patcherly'),
            'Failed to copy rescue MU-plugin' => __('Failed to copy rescue MU-plugin', 'patcherly'),
        ];
        // phpcs:enable WordPress.WP.I18n.MissingTranslatorsComment
        return $catalog;
    }
}

if (!function_exists('patcherly_translate_api_message')) {
    /** Translate one message; values inside it are translated too when they are messages themselves. */
    function patcherly_translate_api_message(string $text): string {
        $catalog = patcherly_api_message_catalog();
        $key = trim($text);
        if ($key === '') {
            return $text;
        }
        if (isset($catalog[$key])) {
            return $catalog[$key];
        }
        foreach ($catalog as $english => $translated) {
            if (strpos($english, '%s') === false) {
                continue;
            }
            $pattern = '/^' . str_replace('%s', '(.+?)', preg_quote($english, '/')) . '$/su';
            if (preg_match($pattern, $key, $match)) {
                return vsprintf($translated, array_map('patcherly_translate_api_message', array_slice($match, 1)));
            }
        }
        return $text;
    }
}

if (!function_exists('patcherly_translate_api_payload')) {
    /**
     * Translate the display fields of an API answer or error row, at any depth.
     * `message` is left out: in an error row it is the logged text.
     *
     * @param array<mixed> $payload
     * @return array<mixed>
     */
    function patcherly_translate_api_payload(array $payload): array {
        $fields = [
            'analysis_reason_display', 'cause_class_display', 'excluded_reason_display', 'safety_warning',
            'apply_dispatch_error', 'failure_reason', 'what', 'next_step', 'detail',
        ];
        foreach ($payload as $field => $value) {
            if (is_array($value)) {
                $payload[$field] = patcherly_translate_api_payload($value);
            } elseif (is_string($value) && in_array($field, $fields, true)) {
                $payload[$field] = patcherly_translate_api_message($value);
            }
        }
        return $payload;
    }
}
