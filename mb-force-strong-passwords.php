<?php
/**
 * Plugin Name:       Force Strong Passwords
 * Plugin URI:        https://github.com/MarkBerube/force-strong-passwords/
 * Description:       Forces privileged users to set a strong password.
 * Version:           2.1.0
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * Author:            Mark Berube & Jason Cosper
 * Author URI:        https://mjberube.com/ & http://jasoncosper.com/
 * License:           GPLv3 or later
 * License URI:       https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain:       mb-force-strong-passwords
 * Domain Path:       /languages
 *
 * @link              https://mjberube.com/
 * @package           MB_Force_Strong_Passwords
 * @author            Mark Berube & Jason Cosper
 * @version           2.1.0
 */

// Exit if accessed directly.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'MB_FSP_PLUGIN_BASE' ) ) {
	define( 'MB_FSP_PLUGIN_BASE', __FILE__ );
}

if ( ! defined( 'MB_FSP_PLUGIN_VERSION' ) ) {
	define( 'MB_FSP_PLUGIN_VERSION', '2.1.0' );
}

if ( ! defined( 'MB_FSP_COMMON_PASSWORD_FILE' ) ) {
	define( 'MB_FSP_COMMON_PASSWORD_FILE', plugin_dir_path( __FILE__ ) . 'mb-force-strong-password-common-list.txt' );
}

if ( ! defined( 'MB_FSP_CAPS_CHECK' ) ) {
	define( 'MB_FSP_CAPS_CHECK', 'publish_posts,upload_files,edit_published_posts' );
}

if ( ! defined( 'MB_FSP_WEAK_ROLES' ) ) {
	define( 'MB_FSP_WEAK_ROLES', 'subscriber,contributor' );
}

require_once plugin_dir_path( __FILE__ ) . 'includes/class-mb-common-password-list.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/class-mb-password-validator.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/class-mb-strong-password-manager.php';

/**
 * Loads the plugin text domain on init for WordPress 6.7+ compatibility.
 *
 * @return void
 */
function mb_fsp_load_textdomain() {
	load_plugin_textdomain(
		'mb-force-strong-passwords',
		false,
		dirname( plugin_basename( __FILE__ ) ) . '/languages'
	);
}
add_action( 'init', 'mb_fsp_load_textdomain' );

/**
 * Initializes the plugin password validation hooks.
 *
 * @return void
 */
function mb_fsp_init() {
	add_action( 'validate_password_reset', 'mb_fsp_validate_password_reset', 10, 2 );
	add_action( 'user_profile_update_errors', 'mb_fsp_validate_profile_update', 0, 3 );
}
add_action( 'plugins_loaded', 'mb_fsp_init' );

/**
 * Checks password resets and adds an error if the password is not strong.
 *
 * @param mixed                          $errors    WordPress error object.
 * @param stdClass|WP_User|WP_Error|null $user_data WordPress user object.
 * @return void
 */
function mb_fsp_validate_password_reset( $errors, $user_data ) {
	MB_Strong_Password_Manager::validate_strong_password( $errors, $user_data );
}

/**
 * Checks user profile updates and adds an error if the password is not strong.
 *
 * @SuppressWarnings("PHPMD.UnusedFormalParameter")
 *
 * @param mixed                          $errors    WordPress error object.
 * @param bool                           $update    Whether this is an existing user update.
 * @param stdClass|WP_User|WP_Error|null $user_data WordPress user object.
 * @return void
 */
function mb_fsp_validate_profile_update( $errors, $update, $user_data ) {
	MB_Strong_Password_Manager::validate_strong_password( $errors, $user_data );
}
