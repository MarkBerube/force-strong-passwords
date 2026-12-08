<?php
/**
 * PHPUnit bootstrap and WordPress test stubs.
 *
 * @package MB_Force_Strong_Passwords
 * @since   2.1.0
 */

/**
 * Class MB_FSP_WP_Mock
 *
 * Holds isolated mock WordPress state for unit tests.
 */
class MB_FSP_WP_Mock {
	/**
	 * Registered filter overrides or callbacks keyed by hook name.
	 *
	 * @var array<string, mixed>
	 */
	public static $filters = array();

	/**
	 * Mock return value for is_network_admin().
	 *
	 * @var bool
	 */
	public static $is_network_admin = false;

	/**
	 * Mock behavior for user_can(): bool, callable, or map of user ID to capabilities.
	 *
	 * @var bool|callable|array<int, array<int|string, bool|string>>
	 */
	public static $user_can = false;

	/**
	 * Registered mock roles keyed by role slug.
	 *
	 * @var array<string, WP_Role>
	 */
	public static $roles = array();

	/**
	 * Mock WP_Filesystem instance or null when unavailable.
	 *
	 * @var Mock_WP_File_System|null
	 */
	public static $filesystem = null;

	/**
	 * Resets all mocked WordPress state, superglobals, and plugin caches.
	 *
	 * @return void
	 */
	public static function reset(): void {
		self::$filters          = array();
		self::$is_network_admin = false;
		self::$user_can         = false;
		self::$roles            = array();
		self::set_filesystem( null );

		$_POST = array();

		if ( class_exists( 'MB_Common_Password_List' ) ) {
			MB_Common_Password_List::reset_cache();
		}
	}

	/**
	 * Registers a filter override value or callback for a hook name.
	 *
	 * @param string $hook_name         Filter hook name.
	 * @param mixed  $callback_or_value Callback or fixed return value.
	 * @return void
	 */
	public static function add_filter( string $hook_name, $callback_or_value ): void {
		self::$filters[ $hook_name ] = $callback_or_value;
	}

	/**
	 * Registers a mock WP_Role for get_role() lookups.
	 *
	 * @param string              $name         Role slug.
	 * @param array<string, bool> $capabilities Map of capability name to granted boolean.
	 * @return WP_Role
	 */
	public static function register_role( string $name, array $capabilities = array() ): WP_Role {
		$role                 = new WP_Role( $name, $capabilities );
		self::$roles[ $name ] = $role;

		return $role;
	}

	/**
	 * Sets the mocked global $wp_filesystem instance.
	 *
	 * @param Mock_WP_File_System|null $filesystem Filesystem mock or null.
	 * @return void
	 */
	public static function set_filesystem( $filesystem ): void {
		global $wp_filesystem;

		self::$filesystem = $filesystem;
		// phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Test harness controls the mocked WP_Filesystem global.
		$wp_filesystem = $filesystem;
	}
}

/**
 * Class WP_Error
 *
 * Lightweight stub of WordPress core WP_Error for unit tests.
 */
class WP_Error {
	/**
	 * Error messages keyed by error code.
	 *
	 * @var array<string, array<int, string>>
	 */
	public $errors = array();

	/**
	 * Error data keyed by error code.
	 *
	 * @var array<string, mixed>
	 */
	public $error_data = array();

	/**
	 * Initializes the error object with an optional initial error.
	 *
	 * @param string $code    Optional error code.
	 * @param string $message Optional error message.
	 * @param mixed  $data    Optional error data.
	 */
	public function __construct( $code = '', $message = '', $data = '' ) {
		if ( '' === $code ) {
			return;
		}

		$this->add( $code, $message, $data );
	}

	/**
	 * Appends an error message and optional data for an error code.
	 *
	 * @param string $code    Error code.
	 * @param string $message Error message.
	 * @param mixed  $data    Optional error data.
	 * @return void
	 */
	public function add( $code, $message, $data = '' ): void {
		$this->errors[ $code ][] = (string) $message;

		if ( '' !== $data ) {
			$this->error_data[ $code ] = $data;
		}
	}

	/**
	 * Returns all registered error codes.
	 *
	 * @return array<int, string>
	 */
	public function get_error_codes(): array {
		return array_keys( $this->errors );
	}

	/**
	 * Returns the first error message for a code, or for the first error code if omitted.
	 *
	 * @param string $code Optional error code.
	 * @return string
	 */
	public function get_error_message( $code = '' ): string {
		if ( '' === $code ) {
			$codes = $this->get_error_codes();
			$code  = $codes[0] ?? '';
		}

		if ( '' === $code || empty( $this->errors[ $code ] ) ) {
			return '';
		}

		return $this->errors[ $code ][0];
	}

	/**
	 * Returns all error messages for a code, or all messages across codes if omitted.
	 *
	 * @param string $code Optional error code.
	 * @return array<int, string>
	 */
	public function get_error_messages( $code = '' ): array {
		if ( '' !== $code ) {
			return $this->errors[ $code ] ?? array();
		}

		$all = array();
		foreach ( $this->errors as $messages ) {
			$all = array_merge( $all, $messages );
		}

		return $all;
	}

	/**
	 * Returns stored error data for a code, or for the first error code if omitted.
	 *
	 * @param string $code Optional error code.
	 * @return mixed
	 */
	public function get_error_data( $code = '' ) {
		if ( '' === $code ) {
			$codes = $this->get_error_codes();
			$code  = $codes[0] ?? '';
		}

		if ( '' === $code || ! array_key_exists( $code, $this->error_data ) ) {
			return null;
		}

		return $this->error_data[ $code ];
	}

	/**
	 * Checks whether any errors have been recorded.
	 *
	 * @return bool
	 */
	public function has_errors(): bool {
		return ! empty( $this->errors );
	}
}

/**
 * Class WP_User
 *
 * Lightweight stub of WordPress core WP_User for unit tests.
 */
class WP_User {
	/**
	 * User ID.
	 *
	 * @var int
	 */
	public $ID = 0; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.PropertyNotSnakeCase -- Matches WordPress core WP_User::$ID.

	/**
	 * User login name.
	 *
	 * @var string
	 */
	public $user_login = '';

	/**
	 * Stored password hash.
	 *
	 * @var string
	 */
	public $user_pass = '';

	/**
	 * User email address.
	 *
	 * @var string
	 */
	public $user_email = '';

	/**
	 * Single role slug when set on the user object.
	 *
	 * @var string
	 */
	public $role = '';

	/**
	 * List of role slugs assigned to the user.
	 *
	 * @var array<int, string>
	 */
	public $roles = array();

	/**
	 * Initializes the mock user object.
	 *
	 * @param int                $id         User ID.
	 * @param string             $user_login User login name.
	 * @param string             $user_pass  Stored password hash.
	 * @param array<int, string> $roles      Assigned role slugs.
	 */
	public function __construct( int $id = 0, string $user_login = '', string $user_pass = '', array $roles = array() ) {
		$this->ID         = $id;
		$this->user_login = $user_login;
		$this->user_pass  = $user_pass;
		$this->roles      = $roles;
	}
}

/**
 * Class WP_Role
 *
 * Lightweight stub of WordPress core WP_Role for unit tests.
 */
class WP_Role {
	/**
	 * Role slug.
	 *
	 * @var string
	 */
	public $name = '';

	/**
	 * Capabilities granted to this role.
	 *
	 * @var array<string, bool>
	 */
	public $capabilities = array();

	/**
	 * Initializes the mock role object.
	 *
	 * @param string              $role         Role slug.
	 * @param array<string, bool> $capabilities Map of capability name to granted boolean.
	 */
	public function __construct( string $role, array $capabilities = array() ) {
		$this->name         = $role;
		$this->capabilities = $capabilities;
	}

	/**
	 * Checks whether the role has the given capability.
	 *
	 * @param string $cap Capability name.
	 * @return bool
	 */
	public function has_cap( $cap ): bool {
		return ! empty( $this->capabilities[ $cap ] );
	}
}

/**
 * Class Mock_WP_File_System
 *
 * Configurable mock of WP_Filesystem_Base for unit tests.
 */
class Mock_WP_File_System {
	/**
	 * Whether exists() reports the file as present.
	 *
	 * @var bool
	 */
	public $exists = true;

	/**
	 * File contents returned by get_contents().
	 *
	 * @var string|false
	 */
	public $contents = '';

	/**
	 * Optional WP_Error instance indicating filesystem errors.
	 *
	 * @var WP_Error|null
	 */
	public $errors = null;

	/**
	 * Number of times get_contents() has been called.
	 *
	 * @var int
	 */
	public $read_count = 0;

	/**
	 * Most recent path passed to exists() or get_contents().
	 *
	 * @var string
	 */
	public $last_path = '';

	/**
	 * Initializes the mock filesystem.
	 *
	 * @param string|false  $contents File contents to return.
	 * @param bool          $exists   Whether the file exists.
	 * @param WP_Error|null $errors   Optional WP_Error instance.
	 */
	public function __construct( $contents = "password1\n", bool $exists = true, ?WP_Error $errors = null ) {
		$this->contents = $contents;
		$this->exists   = $exists;
		$this->errors   = $errors;
	}

	/**
	 * Checks whether the given file exists.
	 *
	 * @param string $file File path.
	 * @return bool
	 */
	public function exists( $file ): bool {
		$this->last_path = (string) $file;

		return $this->exists;
	}

	/**
	 * Reads the mocked file contents and increments the read counter.
	 *
	 * @param string $file File path.
	 * @return string|false
	 */
	public function get_contents( $file ) {
		$this->last_path = (string) $file;
		++$this->read_count;

		return $this->contents;
	}
}

/**
 * Mock of WordPress apply_filters().
 *
 * Returns $value unchanged unless an override or callback is registered in MB_FSP_WP_Mock::$filters.
 *
 * @param string $hook_name Filter hook name.
 * @param mixed  $value     Default filtered value.
 * @param mixed  ...$args   Additional arguments passed to filter callbacks.
 * @return mixed
 */
function apply_filters( $hook_name, $value, ...$args ) {
	if ( ! array_key_exists( $hook_name, MB_FSP_WP_Mock::$filters ) ) {
		return $value;
	}

	$override = MB_FSP_WP_Mock::$filters[ $hook_name ];

	if ( is_callable( $override ) ) {
		return call_user_func_array( $override, array_merge( array( $value ), $args ) );
	}

	return $override;
}

/**
 * Mock of WordPress is_wp_error().
 *
 * @param mixed $thing Value to check.
 * @return bool
 */
function is_wp_error( $thing ): bool {
	return $thing instanceof WP_Error;
}

/**
 * Mock of WordPress is_network_admin().
 *
 * @return bool
 */
function is_network_admin(): bool {
	return MB_FSP_WP_Mock::$is_network_admin;
}

/**
 * Mock of WordPress user_can().
 *
 * @param int|WP_User $user       User ID or WP_User instance.
 * @param string      $capability Capability name.
 * @return bool
 */
function user_can( $user, $capability ): bool {
	if ( is_bool( MB_FSP_WP_Mock::$user_can ) ) {
		return MB_FSP_WP_Mock::$user_can;
	}

	if ( is_callable( MB_FSP_WP_Mock::$user_can ) ) {
		return (bool) call_user_func( MB_FSP_WP_Mock::$user_can, $user, $capability );
	}

	if ( is_array( MB_FSP_WP_Mock::$user_can ) ) {
		$user_id = ( $user instanceof WP_User ) ? (int) $user->ID : (int) $user;

		if ( isset( MB_FSP_WP_Mock::$user_can[ $user_id ] ) && is_array( MB_FSP_WP_Mock::$user_can[ $user_id ] ) ) {
			$caps = MB_FSP_WP_Mock::$user_can[ $user_id ];

			if ( array_key_exists( $capability, $caps ) ) {
				return (bool) $caps[ $capability ];
			}

			return in_array( $capability, $caps, true );
		}
	}

	return false;
}

/**
 * Mock of WordPress get_role().
 *
 * @param string $role Role slug.
 * @return WP_Role|null
 */
function get_role( $role ): ?WP_Role {
	return MB_FSP_WP_Mock::$roles[ $role ] ?? null;
}

/**
 * Mock of WordPress sanitize_text_field().
 *
 * @param string $str Input string.
 * @return string
 */
function sanitize_text_field( $str ): string {
	$text = preg_replace( '@<(script|style)[^>]*?>.*?</\\1>@si', '', (string) $str );
	$text = preg_replace( '/<[^>]*>/', '', (string) $text );
	$text = preg_replace( '/[\r\n\t ]+/', ' ', (string) $text );

	return trim( (string) $text );
}

/**
 * Mock of WordPress wp_unslash().
 *
 * @param string|array<mixed> $value Slashed string or array.
 * @return string|array<mixed>
 */
function wp_unslash( $value ) {
	if ( is_array( $value ) ) {
		return array_map( 'wp_unslash', $value );
	}

	if ( is_string( $value ) ) {
		return stripslashes( $value );
	}

	return $value;
}

/**
 * Mock of WordPress __() translation helper.
 *
 * @param string $text   Text to translate.
 * @param string $domain Optional text domain.
 * @return string
 */
function __( $text, $domain = 'default' ): string {
	unset( $domain );

	return (string) $text;
}

/**
 * Mock of WordPress WP_Filesystem() initializer.
 *
 * @return bool
 */
function WP_Filesystem(): bool {
	global $wp_filesystem;

	if ( null !== MB_FSP_WP_Mock::$filesystem ) {
		// phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Test stub initializes the mocked WP_Filesystem global.
		$wp_filesystem = MB_FSP_WP_Mock::$filesystem;

		return true;
	}

	return false;
}

if ( ! defined( 'MB_FSP_COMMON_PASSWORD_FILE' ) ) {
	define( 'MB_FSP_COMMON_PASSWORD_FILE', 'test.txt' );
}

if ( ! defined( 'MB_FSP_WEAK_ROLES' ) ) {
	define( 'MB_FSP_WEAK_ROLES', 'subscriber,contributor' );
}

if ( ! defined( 'MB_FSP_CAPS_CHECK' ) ) {
	define( 'MB_FSP_CAPS_CHECK', 'publish_posts,upload_files,edit_published_posts' );
}

require_once __DIR__ . '/includes/class-mb-common-password-list.php';
require_once __DIR__ . '/includes/class-mb-password-validator.php';
require_once __DIR__ . '/includes/class-mb-strong-password-manager.php';
