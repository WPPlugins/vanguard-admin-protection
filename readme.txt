=== Vanguard Admin Protection & Notifications ===
Contributors: luisescoffie
Tags: security, admin, protection, audit, notifications
Requires at least: 7.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 4.3.0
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

= 4.3.0 =
Security hardening release: Added internal guard encapsulation, must-use plugin integrity monitoring, optional ZIP upload restrictions, and Multisite Super Admin protection.

= 4.2.0 =
Security hardening release: Added password re-confirmation for sensitive administrator actions, REST API privilege escalation blocking, and Application Password monitoring.

= 4.1.0 =
Security hardening release: Expanded capability-level protection, core role integrity guards, plugin overwrite prevention, and SHA-256 configuration integrity verification.

= 4.0.11 =
Security and reliability update: Added anti-cache headers for external cron scans, updated translations, and hardened access controls.

= 4.0.10 =
Added explicit anti-cache headers to the External Cron REST API endpoint to prevent CDN/reverse-proxy caching.

= 4.0.9 =
Security update: General security hardening and access control improvements for Restricted Administrators.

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

= 4.3.0 =
*   **SECURITY:** Hardened internal state guards against external tampering by third-party code.
*   **SECURITY:** Added integrity monitoring for must-use plugins during scheduled and external security scans.
*   **SECURITY:** Added an optional setting to block custom plugin and theme ZIP uploads for Restricted Administrators.
*   **SECURITY:** Added protection for the site administration email setting, password-change alerts for authorized administrators, and Multisite Super Admin safeguards.

= 4.2.0 =
*   **SECURITY:** Added mandatory current-password confirmation before promoting pending administrators, modifying administrator access lists, or unlocking plugin uninstallation.
*   **SECURITY:** Blocked creation or promotion of privileged administrator accounts via the WordPress REST API.
*   **SECURITY:** Restricted Application Passwords for non-authorized administrators, blocked REST API Application Password creation, and added alerts for administrator email changes.

= 4.1.0 =
*   **SECURITY:** Expanded real-time and scheduled integrity checks to detect and block unauthorized administrative capability grants and custom privileged roles.
*   **SECURITY:** Added integrity guards for core role definitions and default user role settings.
*   **SECURITY:** Prevented unauthorized replacement or overwriting of the plugin package through the admin uploader.
*   **ENHANCEMENT:** Upgraded configuration file integrity verification to SHA-256 with parent-directory support, hardened client IP detection, and added HTTP header token support for external cron triggers.

= 4.0.11 =
*   **ENHANCEMENT:** Synchronized release tag and updated Spanish localization files (`.po`/`.mo`) for the External Cron CDN configuration notice.

= 4.0.10 =
*   **ENHANCEMENT (External Cron Anti-Cache):** Added strict anti-cache headers to the external cron REST API endpoint to prevent CDNs and reverse proxies from caching scan responses.
*   **UI:** Added a configuration notice in the External Cron Settings section advising the use of the HTTP `POST` method on external monitors when behind a CDN/WAF.

= 4.0.9 =
*   **SECURITY:** General security hardening and access control improvements across role and capability verification layers.
*   **SECURITY:** Enhanced protection for plugin configuration options and Restricted Administrator capability boundaries.
*   **FIX:** Improved audit log retention order on log truncation and hardened CSV export validation.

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