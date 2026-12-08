<?php
/**
 * Common password list loader and lookup helper.
 *
 * @package MB_Force_Strong_Passwords
 * @since   2.1.0
 */

/**
 * Class MB_Common_Password_List
 *
 * Loads, caches, and queries the NCSC common compromised password list.
 */
class MB_Common_Password_List {
	/**
	 * In-memory cache of normalized password maps keyed by file path.
	 *
	 * @var array<string, array<array-key, true>>
	 */
	private static $cache = array();

	/**
	 * Returns the list of common passwords loaded from the given file path.
	 *
	 * @param string|null $file_path Optional path to the common password file. Defaults to MB_FSP_COMMON_PASSWORD_FILE.
	 * @return list<string>
	 */
	public static function get_passwords( ?string $file_path = null ): array {
		$map = self::load_password_map( $file_path );

		return array_map( 'strval', array_keys( $map ) );
	}

	/**
	 * Checks whether a password exists in the common password list (case-insensitive, O(1)).
	 *
	 * @param string      $password  Password to check.
	 * @param string|null $file_path Optional path to the common password file. Defaults to MB_FSP_COMMON_PASSWORD_FILE.
	 * @return bool
	 */
	public static function contains( string $password, ?string $file_path = null ): bool {
		$normalized = self::to_lower( $password );

		if ( '' === $normalized ) {
			return false;
		}

		$map = self::load_password_map( $file_path );

		return isset( $map[ $normalized ] );
	}

	/**
	 * Resets the in-memory password cache. Intended for unit testing.
	 *
	 * @return void
	 */
	public static function reset_cache(): void {
		self::$cache = array();
	}

	/**
	 * Loads and caches the associative password map for the specified file path.
	 *
	 * @param string|null $file_path Optional path to the common password file.
	 * @return array<array-key, true>
	 */
	private static function load_password_map( ?string $file_path ): array {
		$path = self::resolve_file_path( $file_path );

		if ( '' === $path ) {
			return array();
		}

		if ( isset( self::$cache[ $path ] ) ) {
			return self::$cache[ $path ];
		}

		$contents = self::read_file_contents( $path );

		if ( null === $contents ) {
			self::$cache[ $path ] = array();
			return array();
		}

		self::$cache[ $path ] = self::parse_contents( $contents );

		return self::$cache[ $path ];
	}

	/**
	 * Resolves the target common password file path.
	 *
	 * @param string|null $file_path Optional explicit file path.
	 * @return string
	 */
	private static function resolve_file_path( ?string $file_path ): string {
		if ( null !== $file_path && '' !== $file_path ) {
			return $file_path;
		}

		if ( defined( 'MB_FSP_COMMON_PASSWORD_FILE' ) ) {
			return (string) MB_FSP_COMMON_PASSWORD_FILE;
		}

		return '';
	}

	/**
	 * Reads the password file contents via WP_Filesystem with a safe local fallback.
	 *
	 * @param string $path Absolute or relative path to the password file.
	 * @return string|null
	 */
	private static function read_file_contents( string $path ): ?string {
		$filesystem = self::get_wp_filesystem();

		if ( null !== $filesystem ) {
			if ( ! $filesystem->exists( $path ) ) {
				return null;
			}

			$contents = $filesystem->get_contents( $path );
			return is_string( $contents ) ? $contents : null;
		}

		if ( is_readable( $path ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local read-only fallback when WP_Filesystem is unavailable.
			$contents = file_get_contents( $path );
			if ( is_string( $contents ) ) {
				return $contents;
			}
		}

		return null;
	}

	/**
	 * Attempts to obtain a usable WP_Filesystem instance.
	 *
	 * @return WP_Filesystem_Base|null
	 */
	private static function get_wp_filesystem() {
		global $wp_filesystem;

		self::load_wp_filesystem_api();

		if ( ! is_object( $wp_filesystem ) && function_exists( 'WP_Filesystem' ) ) {
			WP_Filesystem();
		}

		if ( ! self::is_usable_filesystem( $wp_filesystem ) || self::has_filesystem_errors( $wp_filesystem ) ) {
			return null;
		}

		return $wp_filesystem;
	}

	/**
	 * Loads the WordPress filesystem API file when available.
	 *
	 * @return void
	 */
	private static function load_wp_filesystem_api(): void {
		if ( function_exists( 'WP_Filesystem' ) || ! defined( 'ABSPATH' ) ) {
			return;
		}

		$file_api = ABSPATH . 'wp-admin/includes/file.php';
		if ( file_exists( $file_api ) ) {
			require_once $file_api;
		}
	}

	/**
	 * Checks whether a WP_Filesystem instance has recorded errors.
	 *
	 * @param object $filesystem Filesystem instance.
	 * @return bool
	 */
	private static function has_filesystem_errors( object $filesystem ): bool {
		if ( ! property_exists( $filesystem, 'errors' ) ) {
			return false;
		}

		$errors = $filesystem->errors;

		return is_object( $errors ) && method_exists( $errors, 'has_errors' ) && (bool) $errors->has_errors();
	}

	/**
	 * Determines whether a candidate value is a usable WP_Filesystem instance.
	 *
	 * @param mixed $filesystem Candidate filesystem instance.
	 * @return bool
	 * @phpstan-assert-if-true WP_Filesystem_Base $filesystem
	 */
	private static function is_usable_filesystem( $filesystem ): bool {
		return is_object( $filesystem )
			&& method_exists( $filesystem, 'exists' )
			&& method_exists( $filesystem, 'get_contents' );
	}

	/**
	 * Parses raw file contents into a lowercased associative lookup map.
	 *
	 * @param string $contents Raw file contents.
	 * @return array<array-key, true>
	 */
	private static function parse_contents( string $contents ): array {
		$lines = preg_split( '/\r\n|\r|\n/', $contents );

		if ( ! is_array( $lines ) ) {
			return array();
		}

		$map = array();

		foreach ( $lines as $line ) {
			$trimmed = trim( $line );

			if ( '' === $trimmed || 0 === strpos( $trimmed, '***' ) || 0 === strpos( $trimmed, '--' ) ) {
				continue;
			}

			$map[ self::to_lower( $trimmed ) ] = true;
		}

		return $map;
	}

	/**
	 * Converts a string to lowercase using UTF-8 when mbstring is available.
	 *
	 * @param string $value Input string.
	 * @return string
	 */
	private static function to_lower( string $value ): string {
		if ( function_exists( 'mb_strtolower' ) ) {
			return mb_strtolower( $value, 'UTF-8' );
		}

		return strtolower( $value );
	}
}
