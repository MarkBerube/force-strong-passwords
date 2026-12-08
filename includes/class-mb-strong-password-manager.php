<?php
/**
 * Strong password enforcement manager.
 *
 * @package MB_Force_Strong_Passwords
 * @since   2.0.0
 */

if ( ! class_exists( 'MB_Common_Password_List' ) ) {
	require_once __DIR__ . '/class-mb-common-password-list.php';
}

if ( ! class_exists( 'MB_Password_Validator' ) ) {
	require_once __DIR__ . '/class-mb-password-validator.php';
}

/**
 * Class MB_Strong_Password_Manager
 *
 * Coordinates strong password enforcement for WordPress user creation,
 * profile updates, and password resets.
 */
class MB_Strong_Password_Manager {
	/**
	 * Validates strong passwords during user profile updates and password resets.
	 *
	 * @param mixed                          $errors    WordPress error object.
	 * @param stdClass|WP_User|WP_Error|null $user_data WordPress user object or error.
	 * @return mixed
	 */
	public static function validate_strong_password( $errors, $user_data ) {
		if ( ! is_object( $user_data ) || is_wp_error( $user_data ) || ! is_wp_error( $errors ) ) {
			return $errors;
		}

		list( $password, $role, $user_id, $user_name ) = self::parse_user_data( $user_data );

		if ( false === $password || in_array( 'pass', $errors->get_error_codes(), true ) ) {
			return $errors;
		}

		if ( self::should_enforce_strong_password( $user_id, $role ) && ! self::is_strong_password( $password, $user_name ) ) {
			$default_message = __( '<strong>ERROR</strong>: Please make the password a strong one.', 'mb-force-strong-passwords' );
			$errors->add( 'pass', (string) apply_filters( 'mb_fsp_error_message', $default_message ) );
		}

		return $errors;
	}

	/**
	 * Extracts password, role, user ID, and username from the user object and request data.
	 *
	 * @param stdClass|WP_User|null $user_data WordPress user object.
	 * @return array{0: string|false, 1: string|false, 2: int|false, 3: string}
	 */
	public static function parse_user_data( $user_data ): array {
		$user      = is_object( $user_data ) ? $user_data : new stdClass();
		$role      = self::extract_string_field( $user, 'role', 'role' );
		$user_name = self::extract_string_field( $user, 'user_login', 'user_login' );

		return array(
			self::extract_password( $user ),
			'' !== $role ? $role : false,
			self::extract_user_id( $user ),
			$user_name,
		);
	}

	/**
	 * Checks whether the given user or target role should be required to use a strong password.
	 *
	 * @param int|string|false $user_id WordPress user ID, or false when creating a new user.
	 * @param string|false     $role    Optional target role slug.
	 * @return bool
	 */
	public static function should_enforce_strong_password( $user_id, $role = false ): bool {
		$enforce = self::evaluate_enforcement( $user_id, $role );

		return (bool) apply_filters( 'mb_fsp_enforce_strong_password', $enforce, $user_id, $role );
	}

	/**
	 * Fetches the list of common compromised passwords from the National Cyber Security Centre.
	 *
	 * @return list<string>
	 */
	public static function fetch_common_password_list(): array {
		return MB_Common_Password_List::get_passwords();
	}

	/**
	 * Determines if a password is strong enough.
	 *
	 * @param string $password Password to evaluate.
	 * @param string $username Username to compare against.
	 * @return bool
	 */
	public static function is_strong_password( $password, $username = '' ): bool {
		return MB_Password_Validator::is_strong( (string) $password, (string) $username );
	}

	/**
	 * Evaluates whether strong password enforcement applies before applying filters.
	 *
	 * @param int|string|false $user_id WordPress user ID, or false for a new user.
	 * @param string|false     $role    Target role slug, or false if unavailable.
	 * @return bool
	 */
	private static function evaluate_enforcement( $user_id, $role ): bool {
		if ( is_network_admin() ) {
			return true;
		}

		$check_caps = self::get_check_caps();

		if ( is_numeric( $user_id ) && (int) $user_id > 0 ) {
			$int_user_id = (int) $user_id;
			$has_cap     = self::has_any_cap(
				$check_caps,
				static function ( string $cap ) use ( $int_user_id ): bool {
					return user_can( $int_user_id, $cap );
				}
			);

			if ( $has_cap ) {
				return true;
			}
		}

		return is_string( $role ) && '' !== $role && self::role_requires_strong_password( $role, $check_caps );
	}

	/**
	 * Checks whether a target role requires a strong password.
	 *
	 * @param string   $role       Role slug.
	 * @param string[] $check_caps Capabilities requiring strong passwords.
	 * @phpstan-param list<string> $check_caps
	 * @return bool
	 */
	private static function role_requires_strong_password( string $role, array $check_caps ): bool {
		$role_obj = function_exists( 'get_role' ) ? get_role( $role ) : null;

		if ( is_object( $role_obj ) ) {
			return self::has_any_cap( $check_caps, array( $role_obj, 'has_cap' ) );
		}

		return ! in_array( $role, self::get_weak_roles(), true );
	}

	/**
	 * Evaluates a capability predicate across a list of capability names.
	 *
	 * @param string[]              $caps    Capability names to check.
	 * @phpstan-param list<string>  $caps
	 * @param callable(string):bool $checker Predicate returning true if the capability is granted.
	 * @return bool
	 */
	private static function has_any_cap( array $caps, callable $checker ): bool {
		foreach ( $caps as $cap ) {
			if ( $checker( $cap ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Extracts the raw submitted password without sanitizing special characters.
	 *
	 * Prefers `$_POST['pass1']` because `validate_password_reset` passes a `WP_User`
	 * whose `user_pass` contains the existing password hash from the database.
	 * Only falls back to `$user->user_pass` for non-`WP_User` objects when `$_POST['pass1']` is absent.
	 *
	 * @param stdClass|WP_User $user WordPress user object.
	 * @return string|false
	 */
	private static function extract_password( $user ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- WordPress core verifies nonces before firing user_profile_update_errors and validate_password_reset; passwords are unslashed below and must not be sanitized.
		$post_pass = $_POST['pass1'] ?? null;

		if ( is_string( $post_pass ) ) {
			return '' !== $post_pass ? self::unslash( $post_pass ) : false;
		}

		if ( $user instanceof WP_User ) {
			return false;
		}

		$value = $user->user_pass ?? '';

		return ( is_string( $value ) && '' !== $value ) ? $value : false;
	}

	/**
	 * Extracts a positive numeric user ID from the user object.
	 *
	 * @param stdClass|WP_User $user WordPress user object.
	 * @return int|false
	 */
	private static function extract_user_id( $user ) {
		$raw_id = $user->ID ?? 0;

		return ( is_numeric( $raw_id ) && (int) $raw_id > 0 ) ? (int) $raw_id : false;
	}

	/**
	 * Extracts a non-password string field from the user object, falling back to sanitized POST data.
	 *
	 * @param stdClass|WP_User $user     WordPress user object.
	 * @param string           $prop     Property name on the user object.
	 * @param string           $post_key Fallback POST key name.
	 * @return string
	 */
	private static function extract_string_field( $user, string $prop, string $post_key ): string {
		$value = $user->$prop ?? '';

		if ( is_string( $value ) && '' !== $value ) {
			return $value;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- WordPress core verifies nonces before firing hooks; value is unslashed and sanitized via sanitize_text_field() below.
		$raw = $_POST[ $post_key ] ?? '';

		return is_string( $raw ) ? sanitize_text_field( self::unslash( $raw ) ) : '';
	}

	/**
	 * Removes WordPress magic-quote slashes when wp_unslash() is available.
	 *
	 * @param string $value Input string.
	 * @return string
	 */
	private static function unslash( string $value ): string {
		return function_exists( 'wp_unslash' ) ? (string) wp_unslash( $value ) : $value;
	}

	/**
	 * Returns the list of capabilities requiring a strong password.
	 *
	 * @return list<string>
	 */
	private static function get_check_caps(): array {
		$items = self::parse_list( defined( 'MB_FSP_CAPS_CHECK' ) ? MB_FSP_CAPS_CHECK : '' );

		return self::parse_list( apply_filters( 'mb_fsp_caps_check', $items ) );
	}

	/**
	 * Returns the list of weak role slugs exempt from enforcement when get_role() is unavailable.
	 *
	 * @return list<string>
	 */
	private static function get_weak_roles(): array {
		$items = self::parse_list( defined( 'MB_FSP_WEAK_ROLES' ) ? MB_FSP_WEAK_ROLES : '' );

		return self::parse_list( apply_filters( 'mb_fsp_weak_roles', $items ) );
	}

	/**
	 * Normalizes a comma-separated string or array into a list of trimmed, non-empty strings.
	 *
	 * @param mixed $value Comma-separated string or array of strings.
	 * @return list<string>
	 */
	private static function parse_list( $value ): array {
		$items = is_string( $value ) ? explode( ',', $value ) : $value;

		if ( ! is_array( $items ) ) {
			return array();
		}

		$strings = array_filter( $items, 'is_string' );
		$trimmed = array_map( 'trim', $strings );

		return array_values(
			array_filter(
				$trimmed,
				static function ( string $item ): bool {
					return '' !== $item;
				}
			)
		);
	}
}
