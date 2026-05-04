<?php
if ( ! defined( 'ABSPATH' ) ) exit;

// ==========================================
// LEVEL 1: Map Meta Caps & Editable Roles
// ==========================================

// Remove 'administrator' from the roles dropdown for restricted/unauthorized users
add_filter( 'editable_roles', 'vanguard_ap_filter_editable_roles' );
function vanguard_ap_filter_editable_roles( $roles ) {
    $current_user_id = get_current_user_id();
    $authorized = get_option( 'vanguard_ap_authorized_admins', array() );
    
    // If they are not fully authorized (e.g. Restricted Admin), they cannot assign 'administrator' role
    if ( $current_user_id && ! in_array( $current_user_id, $authorized ) ) {
        if ( isset( $roles['administrator'] ) ) {
            unset( $roles['administrator'] );
        }
    }
    return $roles;
}

// Block restricted/unauthorized users from editing or deleting other administrators
add_filter( 'map_meta_cap', 'vanguard_ap_restrict_admin_editing', 10, 4 );
function vanguard_ap_restrict_admin_editing( $caps, $cap, $user_id, $args ) {
    if ( ( $cap === 'edit_user' || $cap === 'delete_user' || $cap === 'remove_user' || $cap === 'promote_user' ) && isset( $args[0] ) ) {
        $target_user_id = $args[0];
        $target_user = get_userdata( $target_user_id );
        
        // If the target is an administrator
        if ( $target_user && in_array( 'administrator', (array) $target_user->roles ) ) {
            // Allow them to edit their OWN profile
            if ( $user_id === $target_user_id ) {
                return $caps;
            }
            
            // Otherwise, only fully authorized admins can touch them
            $authorized = get_option( 'vanguard_ap_authorized_admins', array() );
            if ( ! in_array( $user_id, $authorized ) ) {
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
function vanguard_ap_block_role_change( $user_id, $role, $old_roles ) {
    if ( $role === 'administrator' ) {
        $current_user_id = get_current_user_id();
        $authorized = get_option( 'vanguard_ap_authorized_admins', array() );
        $restricted = get_option( 'vanguard_ap_restricted_admins', array() );
        $safe_admins = array_merge( $authorized, $restricted );
        $pending_admins = get_option( 'vanguard_ap_pending_admins', array() );
        $is_cli = defined( 'WP_CLI' ) && WP_CLI;
        
        // Case 1: Target user is ALREADY a protected administrator
        if ( in_array( 'administrator', (array) $old_roles ) && in_array( $user_id, $safe_admins ) ) {
            return;
        }
        
        // Case 2: DOER is NOT fully authorized (Includes Restricted Admins) or via WP-CLI
        if ( ( $current_user_id && ! in_array( $current_user_id, $authorized ) ) || $is_cli ) {
            $user = new WP_User( $user_id );
            remove_action( 'set_user_role', 'vanguard_ap_block_role_change', 10 );
            $user->set_role( 'subscriber' );
            add_action( 'set_user_role', 'vanguard_ap_block_role_change', 10, 3 );
            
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
        if ( ! in_array( $user_id, $safe_admins ) ) {
            if ( ! in_array( $user_id, $pending_admins ) ) {
                $pending_admins[] = $user_id;
                update_option( 'vanguard_ap_pending_admins', $pending_admins );
                
                $user = new WP_User( $user_id );
                remove_action( 'set_user_role', 'vanguard_ap_block_role_change', 10 );
                $user->set_role( 'subscriber' );
                add_action( 'set_user_role', 'vanguard_ap_block_role_change', 10, 3 );
                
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
                remove_action( 'set_user_role', 'vanguard_ap_block_role_change', 10 );
                $user->set_role( 'subscriber' );
                add_action( 'set_user_role', 'vanguard_ap_block_role_change', 10, 3 );
            }
        }
    }
}

// ==========================================
// LEVEL 3: Block user meta changes
// ==========================================
add_filter( 'update_user_metadata', 'vanguard_ap_block_meta_change', 10, 4 );
function vanguard_ap_block_meta_change( $check, $object_id, $meta_key, $meta_value ) {
    global $wpdb;
    $capabilities_key = $wpdb->get_blog_prefix() . 'capabilities';
    $role_key = $wpdb->get_blog_prefix() . 'user_level';
    
    if ( $meta_key === $capabilities_key || $meta_key === $role_key ) {
        $current_user_id = get_current_user_id();
        $authorized = get_option( 'vanguard_ap_authorized_admins', array() );
        
        if ( $current_user_id && ! in_array( $current_user_id, $authorized ) ) {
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
function vanguard_ap_monitor_meta_changes( $meta_id, $object_id, $meta_key, $meta_value ) {
    global $wpdb;
    $capabilities_key = $wpdb->get_blog_prefix() . 'capabilities';
    
    if ( $meta_key === $capabilities_key ) {
        $current_user_id = get_current_user_id();
        $authorized = get_option( 'vanguard_ap_authorized_admins', array() );
        
        if ( $current_user_id && ! in_array( $current_user_id, $authorized ) ) {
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
