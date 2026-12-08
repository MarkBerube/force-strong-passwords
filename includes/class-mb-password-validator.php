<?php
/**
 * Password strength validator.
 *
 * @package MB_Force_Strong_Passwords
 * @since   2.1.0
 */

if ( ! class_exists( 'MB_Common_Password_List' ) ) {
	require_once __DIR__ . '/class-mb-common-password-list.php';
}

/**
 * Class MB_Password_Validator
 *
 * Evaluates password strength rules including length, username matching,
 * Unicode character classes, consecutive repeating characters, and common password denylists.
 */
class MB_Password_Validator {
	/**
	 * Default minimum password length.
	 *
	 * @var int
	 */
	const DEFAULT_MIN_LENGTH = 8;

	/**
	 * Determines whether a password meets all strength requirements.
	 *
	 * @param string $password Password to evaluate.
	 * @param string $username Optional username to compare against.
	 * @return bool
	 */
	public static function is_strong( string $password, string $username = '' ): bool {
		$is_strong = self::meets_min_length( $password )
			&& ! self::matches_username( $password, $username )
			&& self::has_required_character_classes( $password )
			&& ! self::has_excessive_repeating_chars( $password )
			&& ! self::is_common_password( $password );

		if ( function_exists( 'apply_filters' ) ) {
			return (bool) apply_filters( 'mb_fsp_is_strong_password', $is_strong, $password, $username );
		}

		return $is_strong;
	}

	/**
	 * Returns the effective minimum password length.
	 *
	 * @return int
	 */
	private static function get_min_length(): int {
		$min_length = self::DEFAULT_MIN_LENGTH;

		if ( function_exists( 'apply_filters' ) ) {
			$filtered = apply_filters( 'mb_fsp_min_length', $min_length );
			if ( is_numeric( $filtered ) && (int) $filtered > 0 ) {
				$min_length = (int) $filtered;
			}
		}

		return $min_length;
	}

	/**
	 * Checks whether the password meets the minimum character length.
	 *
	 * @param string $password Password to evaluate.
	 * @return bool
	 */
	private static function meets_min_length( string $password ): bool {
		$length = function_exists( 'mb_strlen' )
			? mb_strlen( $password, 'UTF-8' )
			: strlen( $password );

		return $length >= self::get_min_length();
	}

	/**
	 * Checks whether the password matches the username (case-insensitive).
	 *
	 * @param string $password Password to evaluate.
	 * @param string $username Username to compare against.
	 * @return bool
	 */
	private static function matches_username( string $password, string $username ): bool {
		if ( '' === $username ) {
			return false;
		}

		return self::to_lower( $password ) === self::to_lower( $username );
	}

	/**
	 * Checks whether the password contains at least one lowercase letter, uppercase letter, and digit.
	 *
	 * @param string $password Password to evaluate.
	 * @return bool
	 */
	private static function has_required_character_classes( string $password ): bool {
		return 1 === preg_match( '/\p{Ll}/u', $password )
			&& 1 === preg_match( '/\p{Lu}/u', $password )
			&& 1 === preg_match( '/\p{Nd}/u', $password );
	}

	/**
	 * Checks whether the password contains 3 or more identical consecutive characters.
	 *
	 * @param string $password Password to evaluate.
	 * @return bool
	 */
	private static function has_excessive_repeating_chars( string $password ): bool {
		return 1 === preg_match( '/(.)\1{2,}/u', $password );
	}

	/**
	 * Checks whether the password appears in the common password list.
	 *
	 * @param string $password Password to evaluate.
	 * @return bool
	 */
	private static function is_common_password( string $password ): bool {
		return MB_Common_Password_List::contains( $password );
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
