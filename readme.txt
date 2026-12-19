=== Neutrope Site Checkup ===
Contributors: neutropeinc
Tags: compatibility, plugin-check, admin, monitoring
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.3.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Check plugin updates for WordPress and PHP compatibility and review plugins for common submission issues.

== Description ==

Use Tools > Compatibility Monitor to see the current WordPress and PHP versions, declared requirements for installed plugins and the active theme, and update status from WordPress update data. Run a scan on demand or use the daily WP-Cron scan. Results are cached. The monitor can alert site administrators through WordPress mail and limits repeat alerts for unchanged findings.

Tools > Review Guard runs on demand. It examines plugin files inside the WordPress plugin directory and can inspect submission ZIP structure without extracting or executing the archive. Results are heuristic and scans can be partial. This tool is not a vulnerability scanner and does not replace Plugin Check, manual review, or directory approval.

The Reference data screen supports manual import of local signed reference bundles. It requires independently trusted signing public keys, PHP Sodium, and a writable WordPress uploads directory. The reference cache is authenticated and encrypted using the site authentication salt before writing; the directory contains no plaintext references, signing keys, or executable files. There is no live advisory feed, external advisory account, or automatic remediation. WordPress update checks and WordPress mail are separate from the local reference feature.

Administration screens use the WordPress user language. Japanese becomes available when a Japanese language pack is installed. Email text is not fully localized.

== Installation ==

If you installed the previous Compatibility Monitor preview under a different plugin directory, deactivate it before activating Site Checkup. Do not run both together. Keep the old ZIP separately for rollback.

1. In WordPress, go to Plugins > Add New Plugin > Upload Plugin, select the ZIP and activate it.
2. Open Tools > Compatibility Monitor and run the first scan.
3. Open Tools > Review Guard to review an eligible plugin or archive.
4. For reference import, configure NWPCM_REFERENCE_PUBLIC_KEYS on the server. The plugin uses a site-scoped subdirectory of the WordPress uploads directory, created only during an authorized import. The reference screen is under Network Settings on multisite. If upgrading from a private preview, retain the old files, remove the obsolete NWPCM_REFERENCE_CACHE_DIR setting only after reviewing the trusted source and sequence, and re-import a fresh signed bundle. If the WordPress authentication salt changes, retain the old encrypted directory as a private backup, and have an administrator verify the current bundle sequence independently before moving the old directory aside and importing a fresh trusted bundle. Old cache migration and cache recovery are not automatic.

== Changelog ==

= 0.3.4 =
* Use WordPress.org translation packs; no compiled translations included.
* Use the WordPress uploads location for the encrypted reference cache.

= 0.3.3 =
* Improve the compatibility and Review Guard tables on narrow screens and show keyboard focus for scrollable regions.
* Preserve diagnostic behavior, saved results, scheduling, notifications, and translations.

= 0.3.2 =
* Add bundled Japanese translations for the administration screens and display translations for known saved messages.

= 0.3.1 =
* Correct daily scheduling for existing and newly added multisite sites.

= 0.3.0 =
* Add offline matching and manual signed reference bundle management.
