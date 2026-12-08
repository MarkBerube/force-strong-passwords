=== Force Strong Passwords ===
Contributors: MarkBerube, boogah, gyrus, simonwheatley, sparanoid, jpry, zyphonic
Tags: passwords, security, users, profile
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 2.1.0
License: GPLv3 or later
License URI: https://www.gnu.org/licenses/gpl-3.0.html

Forces privileged users to set a strong password.

== Description ==

Force Strong Passwords is a WordPress plugin that requires users with privileged capabilities (such as publishing posts, uploading files, or editing published posts) to choose a strong password when creating accounts, updating profiles, or resetting passwords.

Password strength rules:
- Minimum 8 characters (Unicode-aware, filterable via `mb_fsp_min_length`)
- Must not match the username (case-insensitive)
- At least one lowercase letter and at least one uppercase letter (Unicode-aware)
- At least one digit
- Must not contain 3 or more identical consecutive characters
- Must not appear in the National Cyber Security Centre (NCSC) top 100,000 compromised passwords list (case-insensitive)

= Configuration Constants =

You may define these constants in `wp-config.php` before the plugin loads:
- `MB_FSP_CAPS_CHECK`: Comma-separated list of capabilities that trigger strong password enforcement (default: `publish_posts,upload_files,edit_published_posts`).
- `MB_FSP_WEAK_ROLES`: Comma-separated list of fallback weak role slugs used when role capability lookup is unavailable (default: `subscriber,contributor`).
- `MB_FSP_COMMON_PASSWORD_FILE`: Absolute path to a custom newline-delimited common password list file.

= Available Filters =

- `mb_fsp_min_length` `(int $min_length)`: Customize the minimum required password length.
- `mb_fsp_caps_check` `(array $caps)`: Customize the list of capabilities that require a strong password.
- `mb_fsp_weak_roles` `(array $roles)`: Customize the fallback list of exempt weak roles.
- `mb_fsp_enforce_strong_password` `(bool $enforce, int|false $user_id, string|false $role)`: Override whether strong password enforcement applies to a given user or role.
- `mb_fsp_is_strong_password` `(bool $is_strong, string $password, string $username)`: Override the final password strength evaluation result.
- `mb_fsp_error_message` `(string $message)`: Customize the validation error message displayed when a weak password is rejected.

This plugin is a modernized continuation of the archived fork at https://github.com/boogah/force-strong-passwords.

== Installation ==

1. Upload the `force-strong-passwords` directory into the `/wp-content/plugins/` directory.
2. Activate the plugin through the 'Plugins' menu in WordPress.

== Changelog ==

= 2.1.0 =

- Tested and verified compatibility with WordPress 6.5 through 7.2 and PHP 7.4+.
- Loaded plugin text domain on `init` to eliminate WordPress 6.7+ `_load_textdomain_just_in_time` notices and aligned `Text Domain` header to `mb-force-strong-passwords`.
- Fixed `MB_FSP_COMMON_PASSWORD_FILE` path resolution bug so the bundled NCSC common password list is properly loaded.
- Fixed direct-access guard to exit cleanly without calling WordPress functions when `ABSPATH` is not defined.
- Fixed password extraction so special characters are no longer stripped by `sanitize_text_field()` and profile updates without password changes are not blocked.
- Fixed existing password error detection (`get_error_codes()` / `get_error_message()`) and safely handled `WP_Error` user objects during password resets.
- Fixed role enforcement for both new user creation and role promotion using `get_role()` capability checks.
- Refactored into focused classes (`MB_Common_Password_List`, `MB_Password_Validator`, `MB_Strong_Password_Manager`) with O(1) cached common password lookups, Unicode-aware validation, and strict WordPress Coding Standards compliance.
- Added configuration filters: `mb_fsp_min_length`, `mb_fsp_caps_check`, `mb_fsp_weak_roles`, `mb_fsp_enforce_strong_password`, and `mb_fsp_is_strong_password`.

= 2.0 =

Overhaul of the plugin. Added new rules, unit testing and compatibility with the latest WordPress version at the time of writing (6.5.5).
