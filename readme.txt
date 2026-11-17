=== Vanguard Admin Protection & Notifications ===
Contributors: luisescoffie
Tags: security, admin, protection, audit, notifications
Requires at least: 7.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 4.0.10
License: GPLv2 or later
License URI: http://www.gnu.org/licenses/gpl-2.0.html
Donate Link: https://paypal.me/luisescoffie?locale.x=es_XC&country.x=MX

Advanced protection against unauthorized administrator creation, role changes, and direct database access.

== Description ==

Vanguard Admin Protection & Notifications is a vital and strict security plugin for WordPress that shields your site against vulnerabilities, malicious plugins, and direct database access attempts to escalate privileges or create unauthorized administrator users.

**MAIN FEATURES:**
* **RESTRICTED ADMINISTRATORS:** Delegate administrator access safely! Allow your team to manage plugins, themes, and content, while strictly blocking their ability to create or promote new administrators.
* 6 Real-time protection levels against privilege escalation.
* Strict WP-CLI blocking for user creation and updates.
* **Configurable Scan Frequency:** Adjust the database integrity scan interval to 30 minutes, 1, 3, 6, 12, or 24 hours.
* **External Cron Support:** Fully supports ultra-efficient database integrity scanning triggered by your server's Cron via a secure, token-protected REST API endpoint.
* **Visual Scan Tracking:** Real-time visibility of the last exact time the cron executed in your dashboard.
* Monitoring and automatic degradation of unauthorized administrators.
* Detailed audit log table with 90-day automatic retention and CSV export.
* Periodic integrity verification of wp-config.php.
* Prevention of unauthorized plugin deactivation and deletion.

== Disclaimer ==

WordPress® is a registered trademark of the WordPress Foundation. This plugin, "Vanguard Admin Protection & Notifications", is an independent software developed by @luisescoffie and is not affiliated with, sponsored by, endorsed by, or associated with the WordPress Foundation, Automattic Inc., or any of their products or services. The use of the "WordPress" name is for descriptive and compatibility purposes only.

== Installation ==

1. Download the `vanguard-admin-protection` folder.
2. Upload it to the `/wp-content/plugins/` directory.
3. Activate the plugin.
4. Go to Vanguard Admin Protection in the sidebar menu to manage settings.

== Frequently Asked Questions ==

= How does the Restricted Administrators feature work? =
Introduced in v4.0.0, this feature allows you to keep members of your team as Administrators so they can manage content and plugins, but completely blocks their ability to assign the Administrator role to others or edit existing Full Administrators.

= What will this plugin solve? =
This plugin solves the critical vulnerability of unauthorized administrator account creation. It protects against privilege escalation, even via WP-CLI or direct database access.

== Upgrade Notice ==

= 4.0.10 =
Added explicit anti-cache headers to the External Cron REST API endpoint (/v1/scan) to prevent CDN/reverse-proxy caching of GET requests.

= 4.0.9 =
Critical security hardening: Closes unauthenticated (user_id 0) capability escalation vectors, protects plugin options against tampering via options.php, and hardens Restricted Administrator boundaries.

= 4.0.6 =
Critical security update: Improved detection of ghost administrators injected directly into the database.

= 4.0.5 =
Critical fix: Resolved a deadlock cache flush issue during uninstallation via the UI.

= 4.0.4 =
Minor core update to allow extensibility and official Pro integrations.

= 4.0.3 =
Critical internal vulnerability patch regarding capability boundaries and log injection. Upgrade immediately.

= 4.0.2 =
Minor security update: Sanitized variables to comply with best practices.

= 4.0.1 =
Minor update: Added legal trademark disclaimer and improved UI consistency.

== Changelog ==

= 4.0.10 =
*   **ENHANCEMENT (External Cron Anti-Cache):** Added strict `no-store, no-cache, must-revalidate, max-age=0`, `Pragma: no-cache`, and `X-LiteSpeed-Cache-Control: no-cache` headers to the `/v1/scan` REST API endpoint to prevent CDNs and reverse proxies from caching external cron responses.
*   **UI:** Added a configuration notice in the External Cron Settings section advising the use of the HTTP `POST` method on external monitors when behind a CDN/WAF.

= 4.0.9 =
*   **VULNERABILITY PATCH (Unauthenticated Context Protection):** Hardened Levels 2, 3, and 4 (`set_user_role`, `add_user_role`, `update_user_metadata`, `add_user_metadata`) to strictly block privilege escalation attempts originating from unauthenticated contexts (`user_id = 0`).
*   **VULNERABILITY PATCH (Option Tampering Prevention):** Added `pre_update_option` and `pre_delete_option` guards on all plugin security options and `active_plugins` to prevent Restricted Administrators from escalating privileges via `/wp-admin/options.php`.
*   **SECURITY ENHANCEMENT (Restricted Admin Scope):** Scoped `update_user_metadata` blocking specifically to administrator capabilities/levels so Restricted Administrators can safely manage standard non-admin users while being blocked from built-in plugin/theme file editors (`edit_plugins`, `edit_themes`, `edit_files`).
*   **AUDIT & EXPORT FIXES:** Fixed `TRUNCATE` execution order in `vanguard_ap_delete_all_audit_logs()` to preserve the deletion trace, hardened IP validation with `filter_var(FILTER_VALIDATE_IP)`, and moved CSV export to `admin_init` with strict nonce verification.

= 4.0.8 =
*   **COMPATIBILITY:** Verified and tested up to WordPress 7.1.4.

= 4.0.7 =
*   **COMPATIBILITY:** Verified and tested up to WordPress 7.0.

= 4.0.6 =
*   **SECURITY ENHANCEMENT:** Upgraded database integrity verification to query wp_usermeta directly, successfully detecting ghost administrators injected natively via direct database connections, bypassing aggressive object caches.
*   **VERSIONING:** Core bump to 4.0.6.

= 4.0.5 =
*   **BUG FIX:** Fixed a deadlock issue where clearing the object cache upon deactivation wiped the temporary uninstall unlock transient, preventing UI deletion. Migrated to persistent options.
*   **VERSIONING:** Core bump to 4.0.5.

= 4.0.4 =
*   **FEATURE:** Added core hooks (`do_action`) to `audit.php` to permit extensibility and integrations with the new Pro Add-On (Slack, Telegram, etc).
*   **VERSIONING:** Core bump to 4.0.4.

= 4.0.3 =
*   **VULNERABILITY PATCH (Privilege Bypass):** Prevented Restricted Administrators from arbitrarily accessing the Audit Log tools via direct URLs which allowed them to read and wipe audit traces.
*   **VULNERABILITY PATCH (Programmatic Bypass):** Replaced UI-only deactivation hooks (`plugin_action_links`) with strict internal programmatic hooks (`deactivate_plugin` and `delete_plugin`) preventing rogue administrators from intentionally deactivating the plugin using forced/fabricated direct wp-admin URL actions.
*   **SECURITY ENHANCEMENT:** Patched CSV Injection Vulnerabilities during log exports. Escapes characters preventing arbitrary formula executions in Excel/Sheets.
*   **VERSIONING:** Core bump to 4.0.3.

= 4.0.2 =
*   **SECURITY:** Fixed non-sanitized input array warnings reported by WordPress Plugin Check.
*   **COMPLIANCE:** Limited plugin tags to 5 to comply with WordPress.org repository guidelines.
*   **VERSIONING:** Synchronized all project files to version 4.0.2.

= 4.0.1 =
*   **FIX:** Corrected syntax errors in vanguard-admin-protection.php and other includes.
*   **TRADEMARK COMPLIANCE:** Added legal disclaimer regarding WordPress® trademark in footer and documentation.
*   **VERSIONING:** Synchronized all project files to version 4.0.1.

= 4.0.0 (MAJOR RELEASE) =
*   **FEATURE (Restricted Admins):** Support for two tiers of administrators. "Authorized" (Full) and "Restricted" (Maintenance).
*   **UI UPGRADE:** New dropdown interface for role management.

== Screenshots ==

1. On the Dashboard you will find the Overview of the WordPress Installation like: Last System Scan, Total Events, Unauthorized Attemps, Blocked Promotions, Ghost Admins Removed and Rejected Promotions.
2. On the Settings tab you will Manage the Administrators and Give them an Access level, settings on the Scan Frequency and the settings for the external CRON that you can setup on a cronjob for custom scanning intervals.
3. On the Athorize Admin tab you will see new admins waiting on approval.