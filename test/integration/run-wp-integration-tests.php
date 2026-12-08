<?php
/**
 * WordPress 7.2 integration tests for Force Strong Passwords.
 *
 * Run via WP-CLI inside a real WordPress installation:
 *   wp eval-file /var/www/html/wp-content/plugins/force-strong-passwords/test/integration/run-wp-integration-tests.php
 *
 * @package Force_Strong_Passwords
 */

if ( ! defined( 'ABSPATH' ) ) {
	fwrite( STDERR, "This script must be executed via WP-CLI inside WordPress.\n" );
	exit( 1 );
}

require_once ABSPATH . 'wp-admin/includes/plugin.php';
require_once ABSPATH . 'wp-admin/includes/user.php';

// Prevent PHPMailer/sendmail issues in container environments during user updates.
add_filter( 'send_password_change_email', '__return_false' );
add_filter( 'send_email_change_email', '__return_false' );
add_filter( 'pre_wp_mail', '__return_true' );

global $fsp_passed, $fsp_failed;
$fsp_passed               = 0;
$fsp_failed               = 0;
$fsp_doing_it_wrong_calls = array();
$fsp_plugin_php_errors    = array();

add_action(
	'doing_it_wrong_run',
	static function ( $function_name, $message, $version ) use ( &$fsp_doing_it_wrong_calls ) {
		$fsp_doing_it_wrong_calls[] = sprintf(
			'%s: %s (since %s)',
			(string) $function_name,
			(string) $message,
			(string) $version
		);
	},
	10,
	3
);

// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- Capturing runtime PHP warnings/deprecations in integration tests.
set_error_handler(
	static function ( int $errno, string $errstr, string $errfile = '', int $errline = 0 ) use ( &$fsp_plugin_php_errors ): bool {
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.prevent_path_disclosure_error_reporting, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_error_reporting -- Reading current error_reporting mask inside test error handler.
		if ( ! ( error_reporting() & $errno ) ) {
			return false;
		}
		if (
			str_contains( $errfile, 'force-strong-passwords' ) ||
			str_contains( $errstr, 'force-strong-passwords' ) ||
			str_contains( $errstr, '_load_textdomain_just_in_time' )
		) {
			$fsp_plugin_php_errors[] = sprintf( '[%d] %s in %s:%d', $errno, $errstr, $errfile, $errline );
		}
		return false;
	}
);

/**
 * Record an assertion result.
 *
 * @param bool   $condition Whether the assertion passed.
 * @param string $label     Human-readable assertion description.
 * @param string $detail    Optional failure detail.
 */
function fsp_assert( bool $condition, string $label, string $detail = '' ): void {
	global $fsp_passed, $fsp_failed;

	if ( $condition ) {
		++$fsp_passed;
		echo "[PASS] {$label}\n";
	} else {
		++$fsp_failed;
		$suffix = '' !== $detail ? " — {$detail}" : '';
		echo "[FAIL] {$label}{$suffix}\n";
	}
}

/**
 * Inspect whether a WordPress hook has at least one callback registered by this plugin.
 *
 * @param string $hook_name WordPress hook name.
 * @return bool
 */
function fsp_has_plugin_hook( string $hook_name ): bool {
	global $wp_filter;

	if ( ! isset( $wp_filter[ $hook_name ] ) || empty( $wp_filter[ $hook_name ]->callbacks ) ) {
		return false;
	}

	foreach ( $wp_filter[ $hook_name ]->callbacks as $callbacks ) {
		foreach ( $callbacks as $callback_data ) {
			$fn = $callback_data['function'] ?? null;

			if ( is_string( $fn ) ) {
				if (
					str_contains( $fn, 'MB_Strong_Password_Manager' ) ||
					str_starts_with( $fn, 'mb_fsp_' )
				) {
					return true;
				}
			} elseif ( is_array( $fn ) && count( $fn ) === 2 ) {
				$class_name = is_object( $fn[0] ) ? get_class( $fn[0] ) : (string) $fn[0];
				if ( str_contains( $class_name, 'MB_Strong_Password' ) || str_contains( $class_name, 'MB_FSP' ) ) {
					return true;
				}
			} elseif ( $fn instanceof Closure ) {
				$ref      = new ReflectionFunction( $fn );
				$filename = (string) $ref->getFileName();
				if ( str_contains( $filename, 'force-strong-passwords' ) ) {
					return true;
				}
			}
		}
	}

	return false;
}

/**
 * Delete a user by login if it exists.
 *
 * @param string $login Username to remove.
 */
function fsp_delete_user_by_login( string $login ): void {
	$existing = get_user_by( 'login', $login );
	if ( $existing instanceof WP_User ) {
		wp_delete_user( $existing->ID );
	}
}

/**
 * Build a complete $_POST array for updating an existing user via edit_user().
 *
 * @param WP_User $user      User being updated.
 * @param array   $overrides Fields to override.
 * @return array
 */
function fsp_build_update_post( WP_User $user, array $overrides = array() ): array {
	$roles = array_values( $user->roles );
	$role  = $roles[0] ?? 'subscriber';

	return array_merge(
		array(
			'user_id'      => $user->ID,
			'email'        => $user->user_email,
			'nickname'     => $user->nickname ? $user->nickname : $user->user_login,
			'display_name' => $user->display_name ? $user->display_name : $user->user_login,
			'first_name'   => $user->first_name,
			'last_name'    => $user->last_name,
			'role'         => $role,
			'pass1'        => '',
			'pass2'        => '',
		),
		$overrides
	);
}

/**
 * Format a WP_Error or scalar result for failure output.
 *
 * @param mixed $result Return value from edit_user().
 * @return string
 */
function fsp_describe_result( $result ): string {
	if ( is_wp_error( $result ) ) {
		return sprintf(
			'WP_Error(codes=[%s], messages=[%s])',
			implode( ', ', $result->get_error_codes() ),
			implode( ' | ', $result->get_error_messages() )
		);
	}

	// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Formatting test failure diagnostics.
	return sprintf( '%s(%s)', gettype( $result ), var_export( $result, true ) );
}

// =========================================================================
// 1. Environment & WordPress 7.x verification
// =========================================================================
global $wp_version;
echo "============================================================\n";
echo "Force Strong Passwords — WordPress Integration Tests\n";
echo "WordPress Version: {$wp_version}\n";
echo 'PHP Version:       ' . PHP_VERSION . "\n";
echo "============================================================\n";

fsp_assert(
	is_string( $wp_version ) && str_starts_with( $wp_version, '7.' ),
	'WordPress version starts with 7.',
	"Actual version: {$wp_version}"
);

// =========================================================================
// 2. Plugin activation & class autoloading/loading
// =========================================================================
$plugin_file = 'force-strong-passwords/mb-force-strong-passwords.php';
fsp_assert(
	is_plugin_active( $plugin_file ),
	"Plugin is active ({$plugin_file})"
);
fsp_assert(
	class_exists( 'MB_Strong_Password_Manager' ),
	'Class MB_Strong_Password_Manager exists'
);
fsp_assert(
	class_exists( 'MB_Password_Validator' ),
	'Class MB_Password_Validator exists'
);
fsp_assert(
	class_exists( 'MB_Common_Password_List' ),
	'Class MB_Common_Password_List exists'
);

// =========================================================================
// 3. Common password list file & loader
// =========================================================================
fsp_assert(
	defined( 'MB_FSP_COMMON_PASSWORD_FILE' ),
	'Constant MB_FSP_COMMON_PASSWORD_FILE is defined'
);

if ( defined( 'MB_FSP_COMMON_PASSWORD_FILE' ) ) {
	fsp_assert(
		file_exists( MB_FSP_COMMON_PASSWORD_FILE ) && is_readable( MB_FSP_COMMON_PASSWORD_FILE ),
		'MB_FSP_COMMON_PASSWORD_FILE exists and is readable',
		'Path: ' . MB_FSP_COMMON_PASSWORD_FILE
	);
}

$common_passwords = class_exists( 'MB_Common_Password_List' ) ? MB_Common_Password_List::get_passwords() : array();
$common_count     = is_array( $common_passwords ) ? count( $common_passwords ) : 0;
fsp_assert(
	$common_count > 90000,
	"MB_Common_Password_List::get_passwords() loads > 90,000 passwords (loaded: {$common_count})",
	"Loaded count: {$common_count}"
);

// =========================================================================
// 4. Hooks registered
// =========================================================================
fsp_assert(
	fsp_has_plugin_hook( 'user_profile_update_errors' ),
	'Hook user_profile_update_errors is registered by plugin'
);
fsp_assert(
	fsp_has_plugin_hook( 'validate_password_reset' ),
	'Hook validate_password_reset is registered by plugin'
);

// =========================================================================
// 5. Real edit_user() integration flows
// =========================================================================
$admin_user = get_user_by( 'login', 'admin' );
if ( ! ( $admin_user instanceof WP_User ) ) {
	$admins     = get_users(
		array(
			'role'   => 'administrator',
			'number' => 1,
		)
	);
	$admin_user = $admins[0] ?? null;
}

fsp_assert(
	$admin_user instanceof WP_User,
	'Located site administrator user for edit_user() tests'
);

$created_user_ids = array();
$test_logins      = array(
	'fsp_test_admin',
	'fsp_test_sub',
	'fsp_new_admin_weak',
	'fsp_new_admin_strong',
	'fsp_new_sub_weak',
);

foreach ( $test_logins as $login ) {
	fsp_delete_user_by_login( $login );
}

try {
	if ( $admin_user instanceof WP_User ) {
		wp_set_current_user( $admin_user->ID );
	}

	// Create dedicated test users via wp_insert_user() so site admin remains untouched.
	$test_admin_id = wp_insert_user(
		array(
			'user_login' => 'fsp_test_admin',
			'user_pass'  => 'InitAdmin#Pass99',
			'user_email' => 'fsp_test_admin@example.com',
			'role'       => 'administrator',
			'first_name' => 'Initial',
			'last_name'  => 'Admin',
		)
	);
	fsp_assert(
		is_int( $test_admin_id ) && $test_admin_id > 0,
		'Setup: created test administrator user',
		fsp_describe_result( $test_admin_id )
	);
	if ( is_int( $test_admin_id ) ) {
		$created_user_ids[] = $test_admin_id;
	}

	$test_sub_id = wp_insert_user(
		array(
			'user_login' => 'fsp_test_sub',
			'user_pass'  => 'InitSub#Pass99',
			'user_email' => 'fsp_test_sub@example.com',
			'role'       => 'subscriber',
			'first_name' => 'Initial',
			'last_name'  => 'Subscriber',
		)
	);
	fsp_assert(
		is_int( $test_sub_id ) && $test_sub_id > 0,
		'Setup: created test subscriber user',
		fsp_describe_result( $test_sub_id )
	);
	if ( is_int( $test_sub_id ) ) {
		$created_user_ids[] = $test_sub_id;
	}

	$test_admin = get_userdata( $test_admin_id );
	$test_sub   = get_userdata( $test_sub_id );

	// Scenario A: Existing admin updates profile with empty pass1/pass2 -> MUST succeed.
	$_POST    = fsp_build_update_post(
		$test_admin,
		array(
			'first_name' => 'UpdatedAdminFirst',
			'pass1'      => '',
			'pass2'      => '',
		)
	);
	$result_a = edit_user( $test_admin_id );
	fsp_assert(
		is_int( $result_a ) && $result_a === $test_admin_id,
		'Scenario A: Existing admin profile update without password change succeeds',
		fsp_describe_result( $result_a )
	);
	fsp_assert(
		'UpdatedAdminFirst' === get_user_meta( $test_admin_id, 'first_name', true ),
		'Scenario A: Updated first_name persisted on profile save'
	);

	// Scenario B: Existing admin sets weak password -> MUST fail with WP_Error code 'pass'.
	$_POST    = fsp_build_update_post(
		$test_admin,
		array(
			'pass1' => 'weak123',
			'pass2' => 'weak123',
		)
	);
	$result_b = edit_user( $test_admin_id );
	fsp_assert(
		is_wp_error( $result_b ) && in_array( 'pass', $result_b->get_error_codes(), true ),
		'Scenario B: Existing admin rejected for weak password (weak123)',
		fsp_describe_result( $result_b )
	);

	// Scenario C: Existing admin sets NCSC common password ('Password1') -> MUST fail with 'pass'.
	$_POST    = fsp_build_update_post(
		$test_admin,
		array(
			'pass1' => 'Password1',
			'pass2' => 'Password1',
		)
	);
	$result_c = edit_user( $test_admin_id );
	fsp_assert(
		is_wp_error( $result_c ) && in_array( 'pass', $result_c->get_error_codes(), true ),
		'Scenario C: Existing admin rejected for NCSC common password (Password1)',
		fsp_describe_result( $result_c )
	);

	// Scenario D: Existing admin sets strong password with special chars -> MUST succeed + bcrypt verify.
	$special_password = 'My<Str0ng>%20Pass!9';
	$_POST            = fsp_build_update_post(
		$test_admin,
		array(
			'pass1' => $special_password,
			'pass2' => $special_password,
		)
	);
	$result_d         = edit_user( $test_admin_id );
	fsp_assert(
		is_int( $result_d ) && $result_d === $test_admin_id,
		'Scenario D: Existing admin accepts strong password with special chars (My<Str0ng>%20Pass!9)',
		fsp_describe_result( $result_d )
	);

	clean_user_cache( $test_admin_id );
	$updated_admin = get_userdata( $test_admin_id );
	fsp_assert(
		$updated_admin instanceof WP_User && wp_check_password( $special_password, $updated_admin->user_pass, $test_admin_id ),
		'Scenario D: wp_check_password() verifies exact uncorrupted special-char password'
	);
	fsp_assert(
		$updated_admin instanceof WP_User && str_starts_with( $updated_admin->user_pass, '$wp$2y$' ),
		'Scenario D: WordPress 7.2 password hash starts with $wp$2y$ (bcrypt)',
		'Hash prefix: ' . ( $updated_admin instanceof WP_User ? substr( $updated_admin->user_pass, 0, 12 ) : 'N/A' )
	);

	// Scenario D2: Password whose uppercase/digit sit inside angle brackets (catches sanitize_text_field corruption).
	$tag_password = 'my<Str0ng>%20pass!';
	$_POST        = fsp_build_update_post(
		$updated_admin,
		array(
			'pass1' => $tag_password,
			'pass2' => $tag_password,
		)
	);
	$result_d2    = edit_user( $test_admin_id );
	fsp_assert(
		is_int( $result_d2 ) && $result_d2 === $test_admin_id,
		'Scenario D2: Password with uppercase/digit inside <...> is not stripped by sanitization',
		fsp_describe_result( $result_d2 )
	);
	clean_user_cache( $test_admin_id );
	$updated_admin_2 = get_userdata( $test_admin_id );
	fsp_assert(
		$updated_admin_2 instanceof WP_User && wp_check_password( $tag_password, $updated_admin_2->user_pass, $test_admin_id ),
		'Scenario D2: wp_check_password() verifies my<Str0ng>%20pass!'
	);

	// Scenario E: Existing subscriber sets weak password -> MUST succeed.
	$_POST    = fsp_build_update_post(
		$test_sub,
		array(
			'role'  => 'subscriber',
			'pass1' => 'weak123',
			'pass2' => 'weak123',
		)
	);
	$result_e = edit_user( $test_sub_id );
	fsp_assert(
		is_int( $result_e ) && $result_e === $test_sub_id,
		'Scenario E: Existing subscriber allowed to set weak password (weak123)',
		fsp_describe_result( $result_e )
	);

	// Scenario F: Existing subscriber promoted to administrator with weak password -> MUST fail with 'pass'.
	clean_user_cache( $test_sub_id );
	$test_sub = get_userdata( $test_sub_id );
	$_POST    = fsp_build_update_post(
		$test_sub,
		array(
			'role'  => 'administrator',
			'pass1' => 'weak123',
			'pass2' => 'weak123',
		)
	);
	$result_f = edit_user( $test_sub_id );
	fsp_assert(
		is_wp_error( $result_f ) && in_array( 'pass', $result_f->get_error_codes(), true ),
		'Scenario F: Subscriber promoted to administrator rejected for weak password (weak123)',
		fsp_describe_result( $result_f )
	);

	// Scenario G: Creating NEW administrator (edit_user(0)) with weak password -> MUST fail with 'pass'.
	$_POST    = array(
		'user_login' => 'fsp_new_admin_weak',
		'email'      => 'fsp_new_admin_weak@example.com',
		'role'       => 'administrator',
		'first_name' => 'New',
		'last_name'  => 'WeakAdmin',
		'pass1'      => 'weak123',
		'pass2'      => 'weak123',
	);
	$result_g = edit_user( 0 );
	fsp_assert(
		is_wp_error( $result_g ) && in_array( 'pass', $result_g->get_error_codes(), true ),
		'Scenario G: New administrator creation rejected for weak password (weak123)',
		fsp_describe_result( $result_g )
	);
	if ( is_int( $result_g ) && $result_g > 0 ) {
		$created_user_ids[] = $result_g;
	}

	// Scenario H: Creating NEW administrator (edit_user(0)) with strong password -> MUST succeed.
	$_POST    = array(
		'user_login' => 'fsp_new_admin_strong',
		'email'      => 'fsp_new_admin_strong@example.com',
		'role'       => 'administrator',
		'first_name' => 'New',
		'last_name'  => 'StrongAdmin',
		'pass1'      => 'NewAdmin#Strong92',
		'pass2'      => 'NewAdmin#Strong92',
	);
	$result_h = edit_user( 0 );
	fsp_assert(
		is_int( $result_h ) && $result_h > 0,
		'Scenario H: New administrator creation succeeds with strong password (NewAdmin#Strong92)',
		fsp_describe_result( $result_h )
	);
	if ( is_int( $result_h ) && $result_h > 0 ) {
		$created_user_ids[] = $result_h;
	}

	// Scenario I: Creating NEW subscriber (edit_user(0)) with weak password -> MUST succeed.
	$_POST    = array(
		'user_login' => 'fsp_new_sub_weak',
		'email'      => 'fsp_new_sub_weak@example.com',
		'role'       => 'subscriber',
		'first_name' => 'New',
		'last_name'  => 'WeakSub',
		'pass1'      => 'weak123',
		'pass2'      => 'weak123',
	);
	$result_i = edit_user( 0 );
	fsp_assert(
		is_int( $result_i ) && $result_i > 0,
		'Scenario I: New subscriber creation succeeds with weak password (weak123)',
		fsp_describe_result( $result_i )
	);
	if ( is_int( $result_i ) && $result_i > 0 ) {
		$created_user_ids[] = $result_i;
	}

	// =========================================================================
	// 6. Real validate_password_reset hook tests
	// =========================================================================
	clean_user_cache( $test_admin_id );
	$reset_admin = get_userdata( $test_admin_id );

	// 6a: Admin with weak password -> 'pass' error added.
	$_POST            = array( 'pass1' => 'weak123' );
	$reset_errors_bad = new WP_Error();
	do_action( 'validate_password_reset', $reset_errors_bad, $reset_admin );
	fsp_assert(
		in_array( 'pass', $reset_errors_bad->get_error_codes(), true ),
		'validate_password_reset: Admin with weak password adds pass error',
		fsp_describe_result( $reset_errors_bad )
	);

	// 6b: Admin with strong password -> no 'pass' error.
	$_POST             = array( 'pass1' => 'Reset#Str0ngPass9' );
	$reset_errors_good = new WP_Error();
	do_action( 'validate_password_reset', $reset_errors_good, $reset_admin );
	fsp_assert(
		! in_array( 'pass', $reset_errors_good->get_error_codes(), true ),
		'validate_password_reset: Admin with strong password produces no pass error',
		fsp_describe_result( $reset_errors_good )
	);

	// 6c: WP_Error passed as $user -> no warnings, errors, or exceptions.
	$php_errors_before = count( $fsp_plugin_php_errors );
	$_POST             = array( 'pass1' => 'weak123' );
	$reset_errors_err  = new WP_Error();
	$invalid_key_user  = new WP_Error( 'invalidkey', 'Your password reset link appears to be invalid.' );
	$threw_exception   = false;
	try {
		do_action( 'validate_password_reset', $reset_errors_err, $invalid_key_user );
	} catch ( Throwable $e ) {
		$threw_exception = true;
		fsp_assert( false, 'validate_password_reset: WP_Error user must not throw', $e->getMessage() );
	}
	if ( ! $threw_exception ) {
		fsp_assert(
			count( $fsp_plugin_php_errors ) === $php_errors_before && ! in_array( 'pass', $reset_errors_err->get_error_codes(), true ),
			'validate_password_reset: WP_Error passed as $user does not emit warnings or add pass error',
			implode( ' ; ', array_slice( $fsp_plugin_php_errors, $php_errors_before ) )
		);
	}
} finally {
	$_POST = array();
	foreach ( array_unique( $created_user_ids ) as $uid ) {
		if ( is_int( $uid ) && $uid > 0 ) {
			wp_delete_user( $uid );
		}
	}
	foreach ( $test_logins as $login ) {
		fsp_delete_user_by_login( $login );
	}
}

// =========================================================================
// 7. Zero doing_it_wrong / _load_textdomain_just_in_time / debug.log errors
// =========================================================================
fsp_assert(
	empty( $fsp_doing_it_wrong_calls ),
	'Zero doing_it_wrong_run calls triggered during test execution',
	implode( ' | ', $fsp_doing_it_wrong_calls )
);

fsp_assert(
	empty( $fsp_plugin_php_errors ),
	'Zero plugin PHP warnings/notices/deprecations captured at runtime',
	implode( ' | ', $fsp_plugin_php_errors )
);

$debug_log_path   = WP_CONTENT_DIR . '/debug.log';
$debug_log_issues = array();
if ( file_exists( $debug_log_path ) && is_readable( $debug_log_path ) ) {
	$log_lines = file( $debug_log_path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES );
	if ( is_array( $log_lines ) ) {
		foreach ( $log_lines as $line ) {
			if (
				str_contains( $line, '_load_textdomain_just_in_time' ) ||
				str_contains( $line, 'force-strong-passwords' ) ||
				str_contains( $line, 'mb-force-strong-passwords' ) ||
				str_contains( $line, 'MB_Strong_Password' ) ||
				str_contains( $line, 'MB_Password_Validator' ) ||
				str_contains( $line, 'MB_Common_Password_List' )
			) {
				$debug_log_issues[] = $line;
			}
		}
	}
}

fsp_assert(
	empty( $debug_log_issues ),
	'Zero _load_textdomain_just_in_time notices or plugin warnings/deprecations in debug.log',
	implode( "\n  ", $debug_log_issues )
);

restore_error_handler();

// =========================================================================
// Summary
// =========================================================================
echo "============================================================\n";
echo "Results: {$fsp_passed} passed, {$fsp_failed} failed\n";
echo "============================================================\n";

exit( $fsp_failed > 0 ? 1 : 0 );
