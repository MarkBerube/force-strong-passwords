<?php
/**
 * Unit tests for MB_Strong_Password_Manager.
 *
 * @package MB_Force_Strong_Passwords
 * @since   2.0.0
 */

use PHPUnit\Framework\TestCase;

/**
 * Class TestStrongPasswordManager
 *
 * Tests user data parsing, enforcement policy decisions, and WordPress validation hook behavior.
 */
class TestStrongPasswordManager extends TestCase {
	/**
	 * Resets mocked WordPress state before each test.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		MB_FSP_WP_Mock::reset();
		MB_FSP_WP_Mock::set_filesystem( new Mock_WP_File_System( "Password1\nQwerty123\n" ) );
	}

	/**
	 * Resets mocked WordPress state after each test.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		MB_FSP_WP_Mock::reset();
	}

	/**
	 * Tests that POST passwords are unslashed without stripping HTML or percent-encoded characters.
	 *
	 * @return void
	 */
	public function test_parse_user_data_unslashes_post_password_preserving_special_chars(): void {
		$raw_password = 'My<Tag>%20"Pass\'123';
		$_POST        = array(
			'pass1'      => addslashes( $raw_password ),
			'role'       => 'editor',
			'user_login' => 'mark',
		);

		$user     = new stdClass();
		$user->ID = 1;

		$this->assertSame(
			array( $raw_password, 'editor', 1, 'mark' ),
			MB_Strong_Password_Manager::parse_user_data( $user )
		);
	}

	/**
	 * Tests that an empty POST pass1 (profile update without password change) returns false.
	 *
	 * @return void
	 */
	public function test_parse_user_data_returns_false_password_when_post_pass1_is_empty(): void {
		$_POST = array(
			'pass1'      => '',
			'role'       => 'administrator',
			'user_login' => 'admin',
		);

		$user            = new stdClass();
		$user->ID        = 5;
		$user->user_pass = 'ShouldNotBeUsed1';

		$this->assertSame(
			array( false, 'administrator', 5, 'admin' ),
			MB_Strong_Password_Manager::parse_user_data( $user )
		);
	}

	/**
	 * Tests that POST pass1 is extracted instead of WP_User::$user_pass hash during password reset.
	 *
	 * @return void
	 */
	public function test_parse_user_data_prefers_post_pass1_over_wp_user_password_hash(): void {
		$_POST = array(
			'pass1' => 'weak',
		);

		$user = new WP_User( 42, 'editor', '$wp$2y$10$existingdatabasedummyhashvalue1234567890' );

		$this->assertSame(
			array( 'weak', false, 42, 'editor' ),
			MB_Strong_Password_Manager::parse_user_data( $user )
		);
	}

	/**
	 * Tests that WP_User::$user_pass hash is never treated as a submitted password when POST pass1 is absent.
	 *
	 * @return void
	 */
	public function test_parse_user_data_ignores_wp_user_hash_when_post_pass1_missing(): void {
		$user = new WP_User( 42, 'editor', '$wp$2y$10$existingdatabasedummyhashvalue1234567890' );

		$this->assertSame(
			array( false, false, 42, 'editor' ),
			MB_Strong_Password_Manager::parse_user_data( $user )
		);
	}

	/**
	 * Tests fallback to stdClass::$user_pass when POST pass1 is absent.
	 *
	 * @return void
	 */
	public function test_parse_user_data_uses_stdclass_user_pass_when_post_missing(): void {
		$user             = new stdClass();
		$user->ID         = 7;
		$user->user_login = 'alice';
		$user->user_pass  = 'NewPass123!';
		$user->role       = 'editor';

		$this->assertSame(
			array( 'NewPass123!', 'editor', 7, 'alice' ),
			MB_Strong_Password_Manager::parse_user_data( $user )
		);
	}

	/**
	 * Tests that user_login and role prefer object properties and fall back to sanitized POST values.
	 *
	 * @return void
	 */
	public function test_parse_user_data_user_login_and_role_resolution(): void {
		$_POST = array(
			'user_login' => '  <b>post_user</b>  ',
			'role'       => '  <i>subscriber</i>  ',
		);

		$obj_user             = new stdClass();
		$obj_user->ID         = 3;
		$obj_user->user_login = 'object_user';
		$obj_user->role       = 'administrator';

		$this->assertSame(
			array( false, 'administrator', 3, 'object_user' ),
			MB_Strong_Password_Manager::parse_user_data( $obj_user )
		);

		$fallback_user     = new stdClass();
		$fallback_user->ID = 4;

		$this->assertSame(
			array( false, 'subscriber', 4, 'post_user' ),
			MB_Strong_Password_Manager::parse_user_data( $fallback_user )
		);
	}

	/**
	 * Tests integer casting for user ID and false return for missing, zero, or negative IDs.
	 *
	 * @return void
	 */
	public function test_parse_user_data_id_casting_and_missing_zero_handling(): void {
		$string_id_user     = new stdClass();
		$string_id_user->ID = '15';
		$parsed_string_id   = MB_Strong_Password_Manager::parse_user_data( $string_id_user );
		$this->assertSame( 15, $parsed_string_id[2] );

		$zero_id_user     = new stdClass();
		$zero_id_user->ID = 0;
		$parsed_zero_id   = MB_Strong_Password_Manager::parse_user_data( $zero_id_user );
		$this->assertFalse( $parsed_zero_id[2] );

		$missing_id_user = new stdClass();
		$parsed_missing  = MB_Strong_Password_Manager::parse_user_data( $missing_id_user );
		$this->assertFalse( $parsed_missing[2] );

		$negative_id_user     = new stdClass();
		$negative_id_user->ID = -2;
		$parsed_negative      = MB_Strong_Password_Manager::parse_user_data( $negative_id_user );
		$this->assertFalse( $parsed_negative[2] );
	}

	/**
	 * Tests that network admin always enforces strong passwords.
	 *
	 * @return void
	 */
	public function test_should_enforce_for_network_admin(): void {
		MB_FSP_WP_Mock::$is_network_admin = true;

		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( 1, 'subscriber' ) );
		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'subscriber' ) );
	}

	/**
	 * Tests enforcement for existing users with any privileged capability.
	 *
	 * @return void
	 */
	public function test_should_enforce_for_existing_user_with_privileged_caps(): void {
		MB_FSP_WP_Mock::$user_can = array(
			10 => array( 'publish_posts' => true ),
			11 => array( 'upload_files' => true ),
			12 => array( 'edit_published_posts' => true ),
		);

		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( 10 ) );
		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( 11 ) );
		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( 12 ) );
	}

	/**
	 * Tests that existing users without privileged capabilities are not enforced.
	 *
	 * @return void
	 */
	public function test_should_not_enforce_for_existing_subscriber_without_privileged_caps(): void {
		MB_FSP_WP_Mock::$user_can = array(
			20 => array( 'read' => true ),
		);
		MB_FSP_WP_Mock::register_role( 'subscriber', array( 'read' => true ) );

		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( 20 ) );
		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( 20, 'subscriber' ) );
	}

	/**
	 * Tests that promoting an existing subscriber to administrator triggers enforcement.
	 *
	 * @return void
	 */
	public function test_should_enforce_when_existing_subscriber_is_promoted_to_administrator(): void {
		MB_FSP_WP_Mock::$user_can = array(
			21 => array( 'read' => true ),
		);
		MB_FSP_WP_Mock::register_role(
			'administrator',
			array(
				'read'          => true,
				'publish_posts' => true,
			)
		);

		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( 21, 'administrator' ) );
	}

	/**
	 * Tests enforcement for new users with administrator role via get_role() and weak-roles fallback.
	 *
	 * @return void
	 */
	public function test_should_enforce_for_new_user_with_administrator_role(): void {
		// Fallback path when get_role() returns null.
		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'administrator' ) );

		// Role capability lookup path via get_role().
		MB_FSP_WP_Mock::register_role(
			'administrator',
			array(
				'publish_posts' => true,
			)
		);
		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'administrator' ) );
	}

	/**
	 * Tests that new users with subscriber or contributor roles are not enforced.
	 *
	 * @return void
	 */
	public function test_should_not_enforce_for_new_user_with_weak_roles(): void {
		// Weak-roles fallback when get_role() returns null.
		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'subscriber' ) );
		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'contributor' ) );

		// Role capability lookup via get_role().
		MB_FSP_WP_Mock::register_role( 'subscriber', array( 'read' => true ) );
		MB_FSP_WP_Mock::register_role(
			'contributor',
			array(
				'read'       => true,
				'edit_posts' => true,
			)
		);
		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'subscriber' ) );
		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'contributor' ) );
	}

	/**
	 * Tests custom enforcement filters: mb_fsp_caps_check, mb_fsp_weak_roles, and mb_fsp_enforce_strong_password.
	 *
	 * @return void
	 */
	public function test_should_enforce_respects_custom_filters(): void {
		MB_FSP_WP_Mock::$user_can = array(
			30 => array( 'manage_options' => true ),
			31 => array( 'publish_posts' => true ),
		);

		// Array format for mb_fsp_caps_check.
		MB_FSP_WP_Mock::add_filter( 'mb_fsp_caps_check', array( 'manage_options' ) );
		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( 30 ) );
		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( 31 ) );

		// CSV format for mb_fsp_caps_check.
		MB_FSP_WP_Mock::add_filter( 'mb_fsp_caps_check', 'edit_users, manage_options' );
		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( 30 ) );
		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( 31 ) );

		// Custom weak roles fallback list.
		MB_FSP_WP_Mock::reset();
		MB_FSP_WP_Mock::add_filter( 'mb_fsp_weak_roles', array( 'subscriber', 'customer' ) );
		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'customer' ) );
		$this->assertTrue( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'contributor' ) );

		// Final override via mb_fsp_enforce_strong_password.
		$captured = array();
		MB_FSP_WP_Mock::add_filter(
			'mb_fsp_enforce_strong_password',
			static function ( bool $enforce, $user_id, $role ) use ( &$captured ): bool {
				$captured = array( $enforce, $user_id, $role );

				return false;
			}
		);
		$this->assertFalse( MB_Strong_Password_Manager::should_enforce_strong_password( false, 'administrator' ) );
		$this->assertSame( array( true, false, 'administrator' ), $captured );
	}

	/**
	 * Tests that validate_strong_password() adds a pass error for an enforced user with a weak password.
	 *
	 * @return void
	 */
	public function test_validate_adds_pass_error_for_enforced_user_with_weak_password(): void {
		MB_FSP_WP_Mock::$user_can = array(
			1 => array( 'publish_posts' => true ),
		);

		$_POST = array(
			'pass1' => 'weak',
		);

		$errors = new WP_Error();
		$user   = new WP_User( 1, 'admin' );
		$result = MB_Strong_Password_Manager::validate_strong_password( $errors, $user );

		$this->assertSame( $errors, $result );
		$this->assertTrue( $errors->has_errors() );
		$this->assertSame( array( 'pass' ), $errors->get_error_codes() );
		$this->assertSame(
			'<strong>ERROR</strong>: Please make the password a strong one.',
			$errors->get_error_message( 'pass' )
		);
	}

	/**
	 * Tests that validate_strong_password() leaves WP_Error empty for an enforced user with a strong password.
	 *
	 * @return void
	 */
	public function test_validate_leaves_errors_empty_for_enforced_user_with_strong_password(): void {
		MB_FSP_WP_Mock::$user_can = array(
			1 => array( 'publish_posts' => true ),
		);

		$_POST = array(
			'pass1' => 'Str0ngPass!99',
		);

		$errors = new WP_Error();
		$user   = new WP_User( 1, 'admin' );
		MB_Strong_Password_Manager::validate_strong_password( $errors, $user );

		$this->assertFalse( $errors->has_errors() );
	}

	/**
	 * Tests that validate_strong_password() leaves WP_Error empty for an unenforced subscriber.
	 *
	 * @return void
	 */
	public function test_validate_leaves_errors_empty_for_unenforced_user_with_weak_password(): void {
		MB_FSP_WP_Mock::$user_can = array(
			2 => array( 'read' => true ),
		);
		MB_FSP_WP_Mock::register_role( 'subscriber', array( 'read' => true ) );

		$_POST = array(
			'pass1' => 'weak',
		);

		$errors     = new WP_Error();
		$user       = new WP_User( 2, 'sub' );
		$user->role = 'subscriber';
		MB_Strong_Password_Manager::validate_strong_password( $errors, $user );

		$this->assertFalse( $errors->has_errors() );
	}

	/**
	 * Tests that validate_strong_password() leaves WP_Error empty when pass1 is empty on profile update.
	 *
	 * @return void
	 */
	public function test_validate_leaves_errors_empty_on_profile_update_with_empty_pass1(): void {
		MB_FSP_WP_Mock::$user_can = array(
			1 => array( 'publish_posts' => true ),
		);

		$_POST = array(
			'pass1' => '',
		);

		$errors = new WP_Error();
		$user   = new WP_User( 1, 'admin', '$wp$2y$10$existinghashvalue1234567890' );
		MB_Strong_Password_Manager::validate_strong_password( $errors, $user );

		$this->assertFalse( $errors->has_errors() );
	}

	/**
	 * Tests that validate_strong_password() does not add a duplicate pass error.
	 *
	 * @return void
	 */
	public function test_validate_does_not_add_duplicate_pass_error(): void {
		MB_FSP_WP_Mock::$user_can = array(
			1 => array( 'publish_posts' => true ),
		);

		$_POST = array(
			'pass1' => 'weak',
		);

		$errors = new WP_Error( 'pass', 'Passwords do not match.' );
		$user   = new WP_User( 1, 'admin' );
		MB_Strong_Password_Manager::validate_strong_password( $errors, $user );

		$this->assertSame( array( 'Passwords do not match.' ), $errors->get_error_messages( 'pass' ) );
	}

	/**
	 * Tests that passing a WP_Error as $user_data (invalid password reset key) returns $errors safely.
	 *
	 * @return void
	 */
	public function test_validate_handles_wp_error_user_data_safely(): void {
		$_POST = array(
			'pass1' => 'weak',
		);

		$errors            = new WP_Error();
		$invalid_key_error = new WP_Error( 'invalid_key', 'Invalid password reset key.' );
		$result            = MB_Strong_Password_Manager::validate_strong_password( $errors, $invalid_key_error );

		$this->assertSame( $errors, $result );
		$this->assertFalse( $errors->has_errors() );
	}

	/**
	 * Tests that non-WP_Error $errors or null $user_data arguments are returned safely.
	 *
	 * @return void
	 */
	public function test_validate_handles_invalid_arguments_safely(): void {
		$_POST = array(
			'pass1' => 'weak',
		);

		$user   = new WP_User( 1, 'admin' );
		$errors = new WP_Error();

		$this->assertNull( MB_Strong_Password_Manager::validate_strong_password( null, $user ) );
		$this->assertSame( 'not-an-error', MB_Strong_Password_Manager::validate_strong_password( 'not-an-error', $user ) );
		$this->assertSame( $errors, MB_Strong_Password_Manager::validate_strong_password( $errors, null ) );
		$this->assertFalse( $errors->has_errors() );
	}

	/**
	 * Tests customizing the validation error message via the mb_fsp_error_message filter.
	 *
	 * @return void
	 */
	public function test_validate_uses_filtered_error_message(): void {
		MB_FSP_WP_Mock::$user_can = array(
			1 => array( 'publish_posts' => true ),
		);
		MB_FSP_WP_Mock::add_filter( 'mb_fsp_error_message', 'Please choose a stronger password.' );
		$_POST = array(
			'pass1' => 'weak',
		);

		$errors = new WP_Error();
		$user   = new WP_User( 1, 'admin' );
		MB_Strong_Password_Manager::validate_strong_password( $errors, $user );

		$this->assertSame( 'Please choose a stronger password.', $errors->get_error_message( 'pass' ) );
	}

	/**
	 * Tests that is_strong_password() delegates cleanly to MB_Password_Validator.
	 *
	 * @return void
	 */
	public function test_is_strong_password_delegates_to_validator(): void {
		$this->assertTrue( MB_Strong_Password_Manager::is_strong_password( 'Str0ngPass!99', 'mark' ) );
		$this->assertFalse( MB_Strong_Password_Manager::is_strong_password( 'password1', 'mark' ) );
	}
}
