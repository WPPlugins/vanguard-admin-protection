<?php
if ( ! defined( 'ABSPATH' ) ) exit;

// ==========================================
// LEVEL 0: Protect Plugin Options Integrity
// ==========================================

function vanguard_ap_get_protected_options() {
    return array(
        'vanguard_ap_authorized_admins',
        'vanguard_ap_restricted_admins',
        'vanguard_ap_primary_admin_id',
        'vanguard_ap_pending_admins',
        'vanguard_ap_secret_key',
        'vanguard_ap_scan_frequency',
        'vanguard_ap_unlock_uninstall',
    );
}

function vanguard_ap_register_option_protections() {
    foreach ( vanguard_ap_get_protected_options() as $option_name ) {
        add_filter( "pre_update_option_{$option_name}", 'vanguard_ap_protect_option_update', 10, 3 );
    }
}
vanguard_ap_register_option_protections();

function vanguard_ap_protect_option_update( $value, $old_value, $option ) {
    if ( vanguard_ap_internal_op() ) {
        return $value;
    }

    global $pagenow;
    if ( 'options.php' === $pagenow ) {
        return $old_value;
    }

    if ( 'vanguard_ap_primary_admin_id' === $option && ! empty( $old_value ) ) {
        return $old_value;
    }

    if ( ! vanguard_ap_is_current_user_authorized() ) {
        return $old_value;
    }

    return $value;
}

add_filter( 'pre_delete_option', 'vanguard_ap_protect_option_delete', 10, 2 );
function vanguard_ap_protect_option_delete( $delete, $option ) {
    if ( in_array( $option, vanguard_ap_get_protected_options(), true ) ) {
        if ( ! vanguard_ap_internal_op() && ! vanguard_ap_is_current_user_authorized() ) {
            return true; // Returning non-null/true short-circuits delete_option() in WP core
        }
    }
    return $delete;
}

add_filter( 'pre_update_option_active_plugins', 'vanguard_ap_protect_active_plugins_option', 10, 2 );
function vanguard_ap_protect_active_plugins_option( $new_value, $old_value ) {
    if ( vanguard_ap_internal_op() || vanguard_ap_is_current_user_authorized() ) {
        return $new_value;
    }
    $plugin_slug = 'vanguard-admin-protection/vanguard-admin-protection.php';
    if ( is_array( $old_value ) && in_array( $plugin_slug, $old_value, true ) && is_array( $new_value ) && ! in_array( $plugin_slug, $new_value, true ) ) {
        $new_value[] = $plugin_slug;
    }
    return $new_value;
}

// ==========================================
// LEVEL 1: Map Meta Caps & Editable Roles
// ==========================================

// Remove 'administrator' from the roles dropdown for restricted/unauthorized users
add_filter( 'editable_roles', 'vanguard_ap_filter_editable_roles' );
function vanguard_ap_filter_editable_roles( $roles ) {
    if ( ! vanguard_ap_is_current_user_authorized() ) {
        if ( isset( $roles['administrator'] ) ) {
            unset( $roles['administrator'] );
        }
    }
    return $roles;
}

// Block restricted/unauthorized users from editing or deleting other administrators or using file editors
add_filter( 'map_meta_cap', 'vanguard_ap_restrict_admin_editing', 10, 4 );
function vanguard_ap_restrict_admin_editing( $caps, $cap, $user_id, $args ) {
    $user_id    = (int) $user_id;
    $authorized = array_map( 'intval', (array) get_option( 'vanguard_ap_authorized_admins', array() ) );
    $is_auth    = ( $user_id > 0 && in_array( $user_id, $authorized, true ) );

    // Prevent Restricted Admins from using built-in plugin/theme file editors to tamper with security code
    if ( in_array( $cap, array( 'edit_plugins', 'edit_themes', 'edit_files' ), true ) && ! $is_auth ) {
        $caps[] = 'do_not_allow';
        return $caps;
    }

    if ( in_array( $cap, array( 'edit_user', 'delete_user', 'remove_user', 'promote_user' ), true ) && isset( $args[0] ) ) {
        $target_user_id = (int) $args[0];
        $target_user    = get_userdata( $target_user_id );
        
        // If the target is an administrator
        if ( $target_user && in_array( 'administrator', (array) $target_user->roles, true ) ) {
            // Allow them to edit their OWN profile (except promote_user)
            if ( $user_id === $target_user_id && 'promote_user' !== $cap ) {
                return $caps;
            }
            
            // Otherwise, only fully authorized admins can touch them
            if ( ! $is_auth ) {
                $caps[] = 'do_not_allow';
            }
        }
    }
    return $caps;
}

// ==========================================
// LEVEL 2: Block role changes backend and manage pending
// ==========================================
add_action( 'set_user_role', 'vanguard_ap_block_role_change', 10, 3 );
add_action( 'add_user_role', 'vanguard_ap_block_add_user_role', 10, 2 );

function vanguard_ap_block_add_user_role( $user_id, $role ) {
    vanguard_ap_block_role_change( $user_id, $role, array() );
}

function vanguard_ap_block_role_change( $user_id, $role, $old_roles = array() ) {
    if ( vanguard_ap_internal_op() ) {
        return;
    }

    if ( 'administrator' === $role ) {
        $user_id         = (int) $user_id;
        $current_user_id = (int) get_current_user_id();
        $authorized      = array_map( 'intval', (array) get_option( 'vanguard_ap_authorized_admins', array() ) );
        $restricted      = array_map( 'intval', (array) get_option( 'vanguard_ap_restricted_admins', array() ) );
        $safe_admins     = array_merge( $authorized, $restricted );
        $pending_admins  = array_map( 'intval', (array) get_option( 'vanguard_ap_pending_admins', array() ) );
        $is_cli          = defined( 'WP_CLI' ) && WP_CLI;
        $is_auth_doer    = ( $current_user_id > 0 && in_array( $current_user_id, $authorized, true ) && ! $is_cli );
        
        // Case 1: Target user is ALREADY a protected administrator
        if ( in_array( 'administrator', (array) $old_roles, true ) && in_array( $user_id, $safe_admins, true ) ) {
            return;
        }
        
        // Case 2: DOER is NOT fully authorized (Includes unauthenticated user_id=0, Restricted Admins, or WP-CLI)
        if ( ! $is_auth_doer ) {
            vanguard_ap_internal_op( true );
            $user = new WP_User( $user_id );
            $user->set_role( 'subscriber' );
            vanguard_ap_internal_op( false );
            
            /* translators: %1$s: User ID */
            $description_base = __( 'Attempt to promote user ID %1$s to administrator blocked. Reverted to subscriber.', 'vanguard-admin-protection' );
            vanguard_ap_log_audit( 
                'unauthorized_admin_promotion_blocked', 
                sprintf( $description_base, $user_id ), 
                $current_user_id, 
                array( 'target_user' => $user_id, 'old_roles' => $old_roles, 'context' => 'set_user_role' ) 
            );
            
            /* translators: %1$s: User ID */
            $message_base = __( 'An unauthorized attempt to promote user ID %1$s to administrator was detected.', 'vanguard-admin-protection' ) . "\n" . __( 'The action was blocked and the role automatically reverted.', 'vanguard-admin-protection' );
            vanguard_ap_notify_admins( 
                __( 'Critical Security: Promotion Attempt Blocked', 'vanguard-admin-protection' ), 
                sprintf( $message_base, $user_id ) 
            );
            return;
        } 
        
        // Case 3: DOER is Fully Authorized. Legitimate promotion request.
        if ( ! in_array( $user_id, $safe_admins, true ) ) {
            vanguard_ap_internal_op( true );
            if ( ! in_array( $user_id, $pending_admins, true ) ) {
                $pending_admins[] = $user_id;
                update_option( 'vanguard_ap_pending_admins', $pending_admins );
                
                $user = new WP_User( $user_id );
                $user->set_role( 'subscriber' );
                vanguard_ap_internal_op( false );
                
                /* translators: %1$s: User ID of the user being promoted, %2$s: User ID of the user initiating the promotion */
                $description_base = __( 'User ID %1$s queued for administrator authorization by user ID %2$s.', 'vanguard-admin-protection' );
                vanguard_ap_log_audit( 
                    'admin_promotion_pending', 
                    sprintf( $description_base, $user_id, $current_user_id ), 
                    $current_user_id, 
                    array( 'target_user' => $user_id, 'context' => 'set_user_role_pending' ) 
                );
                
                /* translators: %1$s: User ID of the user being proposed, %2$s: User ID of the user who proposed */
                $message_base = __( 'User ID %1$s has been proposed for the administrator role by user ID %2$s.', 'vanguard-admin-protection' ) . "\n" . __( 'Requires explicit authorization in the plugin\'s "Authorize Admins" section.', 'vanguard-admin-protection' );
                vanguard_ap_notify_admins( 
                    __( 'Security Alert: Administrator Promotion Pending', 'vanguard-admin-protection' ), 
                    sprintf( $message_base, $user_id, $current_user_id ) 
                );
            } else {
                $user = new WP_User( $user_id );
                $user->set_role( 'subscriber' );
                vanguard_ap_internal_op( false );
            }
        }
    }
}

// ==========================================
// LEVEL 3: Block user meta changes
// ==========================================
add_filter( 'update_user_metadata', 'vanguard_ap_block_meta_change', 10, 4 );
add_filter( 'add_user_metadata', 'vanguard_ap_block_meta_change', 10, 4 );
function vanguard_ap_block_meta_change( $check, $object_id, $meta_key, $meta_value ) {
    if ( vanguard_ap_internal_op() ) {
        return $check;
    }

    global $wpdb;
    $capabilities_key = $wpdb->get_blog_prefix() . 'capabilities';
    $role_key         = $wpdb->get_blog_prefix() . 'user_level';
    
    if ( $meta_key === $capabilities_key || $meta_key === $role_key ) {
        $is_cli = defined( 'WP_CLI' ) && WP_CLI;
        if ( vanguard_ap_is_current_user_authorized() && ! $is_cli ) {
            return $check;
        }

        $object_id       = (int) $object_id;
        $current_user_id = (int) get_current_user_id();
        $authorized      = array_map( 'intval', (array) get_option( 'vanguard_ap_authorized_admins', array() ) );
        $restricted      = array_map( 'intval', (array) get_option( 'vanguard_ap_restricted_admins', array() ) );
        $safe_admins     = array_merge( $authorized, $restricted );

        $grants_admin = false;
        if ( $meta_key === $capabilities_key ) {
            $caps = is_array( $meta_value ) ? $meta_value : maybe_unserialize( $meta_value );
            if ( ( is_array( $caps ) && ! empty( $caps['administrator'] ) ) || ( is_string( $meta_value ) && strpos( $meta_value, 'administrator' ) !== false ) ) {
                $grants_admin = true;
            }
        } elseif ( $meta_key === $role_key && (int) $meta_value >= 8 ) {
            $grants_admin = true;
        }

        $target_is_admin = in_array( $object_id, $safe_admins, true );

        if ( $grants_admin || $target_is_admin ) {
            /* translators: %1$s: Meta key, %2$s: User ID */
            $description_base = __( 'Attempt to modify critical user metadata (%1$s) for user ID %2$s', 'vanguard-admin-protection' );
            vanguard_ap_log_audit( 
                'unauthorized_meta_change_attempt', 
                sprintf( $description_base, $meta_key, $object_id ), 
                $current_user_id, 
                array( 'modified_key' => $meta_key, 'target_user' => $object_id ) 
            );
            return false;
        }
    }
    return $check;
}

// ==========================================
// LEVEL 4: Monitor changes in wp_usermeta
// ==========================================
add_action( 'updated_user_meta', 'vanguard_ap_monitor_meta_changes', 10, 4 );
add_action( 'added_user_meta', 'vanguard_ap_monitor_meta_changes', 10, 4 );
function vanguard_ap_monitor_meta_changes( $meta_id, $object_id, $meta_key, $meta_value ) {
    if ( vanguard_ap_internal_op() ) {
        return;
    }

    global $wpdb;
    $capabilities_key = $wpdb->get_blog_prefix() . 'capabilities';
    
    if ( $meta_key === $capabilities_key && ! vanguard_ap_is_current_user_authorized() ) {
        $caps = is_array( $meta_value ) ? $meta_value : maybe_unserialize( $meta_value );
        $has_admin = ( is_array( $caps ) && ! empty( $caps['administrator'] ) ) || ( is_string( $meta_value ) && strpos( $meta_value, 'administrator' ) !== false );

        if ( $has_admin ) {
            $current_user_id = (int) get_current_user_id();
            /* translators: %1$s: User ID */
            $description_base = __( 'Suspicious change detected in user %1$s capabilities', 'vanguard-admin-protection' );
            vanguard_ap_log_audit( 
                'suspicious_meta_update', 
                sprintf( $description_base, $object_id ), 
                $current_user_id, 
                array( 'modified_value' => $meta_value ) 
            );
            
            /* translators: %1$s: User ID */
            $message_base = __( 'A suspicious modification to user ID %1$s\'s capabilities has been detected.', 'vanguard-admin-protection' ) . "\n" . __( 'Review the audit log.', 'vanguard-admin-protection' );
            vanguard_ap_notify_admins( 
                __( 'Security Alert: Capabilities Change', 'vanguard-admin-protection' ), 
                sprintf( $message_base, $object_id ) 
            );
        }
    }
}

// ==========================================
// LEVEL 6: Block WP-CLI
// ==========================================
if ( defined( 'WP_CLI' ) && WP_CLI ) {
    WP_CLI::add_hook( 'before_invoke:user create', 'vanguard_ap_block_cli_user_create' );
    WP_CLI::add_hook( 'before_invoke:user update', 'vanguard_ap_block_cli_user_update' );
    WP_CLI::add_hook( 'before_invoke:user set-role', 'vanguard_ap_block_cli_user_role' );
    WP_CLI::add_hook( 'before_invoke:user add-role', 'vanguard_ap_block_cli_user_role' );
    WP_CLI::add_hook( 'before_invoke:user add-cap', 'vanguard_ap_block_cli_user_role' );
    
    function vanguard_ap_block_cli_user_create() {
        vanguard_ap_log_audit( 'unauthorized_create_users_attempt', __( 'Blocked attempt to create user via WP-CLI', 'vanguard-admin-protection' ), 0, array( 'context' => 'WP-CLI' ) );
        WP_CLI::error( __( 'Security: User creation via WP-CLI is blocked by Vanguard Admin Protection.', 'vanguard-admin-protection' ) );
    }
    
    function vanguard_ap_block_cli_user_update() {
        vanguard_ap_log_audit( 'unauthorized_meta_change_attempt', __( 'Blocked attempt to update user via WP-CLI', 'vanguard-admin-protection' ), 0, array( 'context' => 'WP-CLI' ) );
        WP_CLI::error( __( 'Security: User updates via WP-CLI are blocked.', 'vanguard-admin-protection' ) );
    }

    function vanguard_ap_block_cli_user_role() {
        vanguard_ap_log_audit( 'unauthorized_promote_users_attempt', __( 'Blocked attempt to change role via WP-CLI', 'vanguard-admin-protection' ), 0, array( 'context' => 'WP-CLI' ) );
        WP_CLI::error( __( 'Security: Role changes via WP-CLI are blocked.', 'vanguard-admin-protection' ) );
    }
}
