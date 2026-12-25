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
        'vanguard_ap_config_hash',
        'vanguard_ap_mu_plugins_hash',
        'vanguard_ap_block_restricted_uploads',
    );
}

/**
 * Returns the list of administrative capabilities that must never be granted
 * by unauthorized users or unauthenticated contexts.
 *
 * @return array List of privileged capability names.
 */
function vanguard_ap_get_privileged_caps() {
    return array(
        'administrator',
        'manage_options',
        'promote_users',
        'create_users',
        'delete_users',
        'edit_users',
        'activate_plugins',
        'install_plugins',
        'edit_plugins',
        'delete_plugins',
        'edit_themes',
    );
}

/**
 * Checks whether a role name is administrator or holds administrative capabilities.
 *
 * @param string $role_name Role slug.
 * @return bool True if privileged.
 */
function vanguard_ap_role_is_privileged( $role_name ) {
    if ( 'administrator' === $role_name ) {
        return true;
    }
    $role_obj = get_role( $role_name );
    if ( ! $role_obj || ! is_array( $role_obj->capabilities ) ) {
        return false;
    }
    foreach ( vanguard_ap_get_privileged_caps() as $priv_cap ) {
        if ( ! empty( $role_obj->capabilities[ $priv_cap ] ) ) {
            return true;
        }
    }
    return false;
}

/**
 * Checks whether a capabilities meta value grants administrator or privileged capabilities.
 *
 * @param mixed $meta_value Raw or unserialized capabilities value.
 * @return bool True if privileged.
 */
function vanguard_ap_caps_array_is_privileged( $meta_value ) {
    $caps = is_array( $meta_value ) ? $meta_value : maybe_unserialize( $meta_value );
    if ( is_array( $caps ) ) {
        $priv_caps = vanguard_ap_get_privileged_caps();
        foreach ( $caps as $cap_key => $granted ) {
            if ( ! $granted ) {
                continue;
            }
            if ( in_array( $cap_key, $priv_caps, true ) || vanguard_ap_role_is_privileged( $cap_key ) ) {
                return true;
            }
        }
    } elseif ( is_string( $meta_value ) ) {
        foreach ( vanguard_ap_get_privileged_caps() as $priv_cap ) {
            if ( false !== strpos( $meta_value, '"' . $priv_cap . '"' ) ) {
                return true;
            }
        }
    }
    return false;
}

function vanguard_ap_register_option_protections() {
    foreach ( vanguard_ap_get_protected_options() as $option_name ) {
        add_filter( "pre_update_option_{$option_name}", 'vanguard_ap_protect_option_update', 10, 3 );
    }
    global $wpdb;
    if ( isset( $wpdb ) ) {
        $roles_option = $wpdb->get_blog_prefix() . 'user_roles';
        add_filter( "pre_update_option_{$roles_option}", 'vanguard_ap_protect_user_roles_option', 10, 2 );
    }
}
vanguard_ap_register_option_protections();

add_filter( 'pre_update_option_default_role', 'vanguard_ap_protect_default_role_option', 10, 2 );
function vanguard_ap_protect_default_role_option( $new_value, $old_value ) {
    if ( vanguard_ap_internal_op() || vanguard_ap_is_current_user_authorized() ) {
        return $new_value;
    }
    if ( vanguard_ap_role_is_privileged( (string) $new_value ) ) {
        vanguard_ap_log_audit(
            'unauthorized_default_role_change',
            __( 'Blocked unauthorized attempt to set a privileged role as the default user role.', 'vanguard-admin-protection' ),
            (int) get_current_user_id(),
            array( 'attempted_role' => sanitize_text_field( (string) $new_value ) )
        );
        return $old_value;
    }
    return $new_value;
}

function vanguard_ap_protect_user_roles_option( $new_roles, $old_roles ) {
    if ( vanguard_ap_internal_op() || vanguard_ap_is_current_user_authorized() ) {
        return $new_roles;
    }
    if ( ! is_array( $new_roles ) || ! is_array( $old_roles ) ) {
        return $new_roles;
    }

    $priv_caps = vanguard_ap_get_privileged_caps();
    foreach ( $new_roles as $role_slug => $role_data ) {
        if ( 'administrator' === $role_slug ) {
            continue;
        }
        $new_caps = isset( $role_data['capabilities'] ) && is_array( $role_data['capabilities'] ) ? $role_data['capabilities'] : array();
        $old_caps = isset( $old_roles[ $role_slug ]['capabilities'] ) && is_array( $old_roles[ $role_slug ]['capabilities'] ) ? $old_roles[ $role_slug ]['capabilities'] : array();

        foreach ( $priv_caps as $priv_cap ) {
            if ( ! empty( $new_caps[ $priv_cap ] ) && empty( $old_caps[ $priv_cap ] ) ) {
                vanguard_ap_log_audit(
                    'unauthorized_roles_tampering',
                    __( 'Blocked unauthorized attempt to inject administrative capabilities into WordPress roles.', 'vanguard-admin-protection' ),
                    (int) get_current_user_id(),
                    array( 'role' => sanitize_text_field( $role_slug ), 'capability' => $priv_cap )
                );
                return $old_roles;
            }
        }
    }
    return $new_roles;
}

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

    // Optional toggle: Block Restricted Admins from uploading custom plugin/theme ZIP files
    if ( ! $is_auth && '1' === (string) get_option( 'vanguard_ap_block_restricted_uploads', '0' ) && in_array( $cap, array( 'upload_plugins', 'upload_themes' ), true ) ) {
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

    if ( vanguard_ap_role_is_privileged( $role ) ) {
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
            vanguard_ap_run_internal( function() use ( $user_id ) {
                $user = new WP_User( $user_id );
                $user->set_role( 'subscriber' );
            } );
            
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
            if ( ! in_array( $user_id, $pending_admins, true ) ) {
                vanguard_ap_run_internal( function() use ( $user_id, $pending_admins ) {
                    $pending_admins[] = $user_id;
                    update_option( 'vanguard_ap_pending_admins', $pending_admins );

                    $user = new WP_User( $user_id );
                    $user->set_role( 'subscriber' );
                } );
                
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
                vanguard_ap_run_internal( function() use ( $user_id ) {
                    $user = new WP_User( $user_id );
                    $user->set_role( 'subscriber' );
                } );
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
            $grants_admin = vanguard_ap_caps_array_is_privileged( $meta_value );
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
        $has_admin = vanguard_ap_caps_array_is_privileged( $meta_value );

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

// ==========================================
// LEVEL 7: REST API User Creation & Application Passwords Hardening (JS/XSS Defense)
// ==========================================

add_filter( 'rest_pre_insert_user', 'vanguard_ap_block_rest_privileged_user', 10, 2 );
function vanguard_ap_block_rest_privileged_user( $prepared_user, $request ) {
    $requested_roles = array();

    if ( is_object( $prepared_user ) && ! empty( $prepared_user->role ) ) {
        $requested_roles[] = (string) $prepared_user->role;
    }

    $param_roles = $request->get_param( 'roles' );
    if ( is_array( $param_roles ) ) {
        foreach ( $param_roles as $r ) {
            $requested_roles[] = (string) $r;
        }
    } elseif ( is_string( $param_roles ) && '' !== $param_roles ) {
        $requested_roles[] = $param_roles;
    }

    foreach ( array_unique( $requested_roles ) as $role_slug ) {
        if ( vanguard_ap_role_is_privileged( $role_slug ) ) {
            $current_user_id = (int) get_current_user_id();
            vanguard_ap_log_audit(
                'rest_privileged_user_blocked',
                __( 'Blocked attempt to create or promote a privileged administrator via the REST API.', 'vanguard-admin-protection' ),
                $current_user_id,
                array( 'attempted_role' => sanitize_text_field( $role_slug ), 'route' => (string) $request->get_route() )
            );
            vanguard_ap_notify_admins(
                __( 'Critical Security: REST API Admin Creation Blocked', 'vanguard-admin-protection' ),
                __( 'An attempt to create or promote a privileged administrator via the WordPress REST API was blocked.', 'vanguard-admin-protection' )
            );
            return new WP_Error(
                'vanguard_ap_rest_admin_blocked',
                esc_html__( 'Security: Creating or promoting privileged administrators via the REST API is blocked by Vanguard Admin Protection.', 'vanguard-admin-protection' ),
                array( 'status' => 403 )
            );
        }
    }

    return $prepared_user;
}

add_filter( 'wp_is_application_passwords_available_for_user', 'vanguard_ap_restrict_app_passwords_for_restricted_admins', 99, 2 );
function vanguard_ap_restrict_app_passwords_for_restricted_admins( $available, $user ) {
    if ( ! $user || ! isset( $user->ID ) ) {
        return $available;
    }
    $roles = isset( $user->roles ) ? (array) $user->roles : array();
    $is_privileged = false;
    foreach ( $roles as $role_slug ) {
        if ( vanguard_ap_role_is_privileged( $role_slug ) ) {
            $is_privileged = true;
            break;
        }
    }
    if ( $is_privileged ) {
        $authorized = array_map( 'intval', (array) get_option( 'vanguard_ap_authorized_admins', array() ) );
        if ( ! in_array( (int) $user->ID, $authorized, true ) ) {
            return false;
        }
    }
    return $available;
}

add_filter( 'rest_pre_dispatch', 'vanguard_ap_block_rest_app_password_creation', 10, 3 );
function vanguard_ap_block_rest_app_password_creation( $result, $server, $request ) {
    if ( null !== $result ) {
        return $result;
    }
    if ( 'POST' === $request->get_method() && preg_match( '#^/wp/v2/users/[^/]+/application-passwords#', (string) $request->get_route() ) ) {
        $current_user_id = (int) get_current_user_id();
        vanguard_ap_log_audit(
            'rest_app_password_blocked',
            __( 'Blocked attempt to create an Application Password via the REST API.', 'vanguard-admin-protection' ),
            $current_user_id,
            array( 'route' => (string) $request->get_route() )
        );
        vanguard_ap_notify_admins(
            __( 'Critical Security: REST API Application Password Blocked', 'vanguard-admin-protection' ),
            __( 'An attempt to create a WordPress Application Password via the REST API was blocked.', 'vanguard-admin-protection' )
        );
        return new WP_Error(
            'vanguard_ap_rest_app_password_blocked',
            esc_html__( 'Security: Creating Application Passwords via the REST API is blocked by Vanguard Admin Protection.', 'vanguard-admin-protection' ),
            array( 'status' => 403 )
        );
    }
    return $result;
}

add_action( 'wp_create_application_password', 'vanguard_ap_monitor_app_password_creation', 10, 4 );
function vanguard_ap_monitor_app_password_creation( $user_id, $new_item, $new_password, $request ) {
    $user = get_userdata( (int) $user_id );
    if ( $user && in_array( 'administrator', (array) $user->roles, true ) ) {
        $app_name = isset( $new_item['name'] ) ? sanitize_text_field( (string) $new_item['name'] ) : __( 'Unknown', 'vanguard-admin-protection' );
        /* translators: %1$s: Application name, %2$d: User ID */
        $desc = sprintf( __( 'Application Password "%1$s" created for administrator user ID %2$d.', 'vanguard-admin-protection' ), $app_name, (int) $user_id );
        vanguard_ap_log_audit( 'admin_app_password_created', $desc, (int) get_current_user_id(), array( 'target_user' => (int) $user_id, 'app_name' => $app_name ) );
        vanguard_ap_notify_admins( __( 'Security Alert: Admin Application Password Created', 'vanguard-admin-protection' ), $desc );
    }
}

add_action( 'profile_update', 'vanguard_ap_monitor_admin_email_change', 10, 2 );
function vanguard_ap_monitor_admin_email_change( $user_id, $old_user_data ) {
    $user_id    = (int) $user_id;
    $authorized = array_map( 'intval', (array) get_option( 'vanguard_ap_authorized_admins', array() ) );
    if ( ! in_array( $user_id, $authorized, true ) ) {
        return;
    }

    $new_user = get_userdata( $user_id );
    if ( ! $new_user || ! $old_user_data ) {
        return;
    }

    if ( ! empty( $old_user_data->user_pass ) && $old_user_data->user_pass !== $new_user->user_pass ) {
        $pass_desc = sprintf(
            /* translators: %d: User ID */
            __( 'Authorized administrator (ID %d) password was changed.', 'vanguard-admin-protection' ),
            $user_id
        );
        vanguard_ap_log_audit( 'authorized_admin_password_changed', $pass_desc, (int) get_current_user_id(), array( 'target_user' => $user_id ) );
        vanguard_ap_notify_admins( __( 'Security Alert: Authorized Admin Password Changed', 'vanguard-admin-protection' ), $pass_desc );
    }

    if ( $old_user_data->user_email === $new_user->user_email ) {
        return;
    }

    $desc = sprintf(
        /* translators: %1$d: User ID, %2$s: Old email, %3$s: New email */
        __( 'Authorized administrator (ID %1$d) email changed from %2$s to %3$s.', 'vanguard-admin-protection' ),
        $user_id,
        sanitize_email( $old_user_data->user_email ),
        sanitize_email( $new_user->user_email )
    );
    vanguard_ap_log_audit( 'authorized_admin_email_changed', $desc, (int) get_current_user_id(), array( 'target_user' => $user_id ) );
    vanguard_ap_notify_admins( __( 'Critical Security Alert: Authorized Admin Email Changed', 'vanguard-admin-protection' ), $desc );

    if ( is_email( $old_user_data->user_email ) ) {
        wp_mail(
            $old_user_data->user_email,
            __( '[Vanguard Admin Protection] Critical Security Alert: Your Admin Email Was Changed', 'vanguard-admin-protection' ),
            $desc . "\n\n" . __( 'If you did not authorize this change, investigate your site immediately.', 'vanguard-admin-protection' )
        );
    }
}

// Protect global admin_email option from unauthorized changes
add_filter( 'pre_update_option_admin_email', 'vanguard_ap_protect_admin_email_option', 10, 2 );
function vanguard_ap_protect_admin_email_option( $new_value, $old_value ) {
    if ( vanguard_ap_internal_op() || vanguard_ap_is_current_user_authorized() ) {
        return $new_value;
    }
    if ( $new_value !== $old_value ) {
        vanguard_ap_log_audit(
            'unauthorized_admin_email_change',
            __( 'Blocked unauthorized attempt to change the site admin_email option.', 'vanguard-admin-protection' ),
            (int) get_current_user_id(),
            array( 'attempted_email' => sanitize_email( (string) $new_value ) )
        );
        vanguard_ap_notify_admins(
            __( 'Critical Security Alert: Site Admin Email Change Blocked', 'vanguard-admin-protection' ),
            __( 'An unauthorized user attempted to modify the site administration email address.', 'vanguard-admin-protection' )
        );
    }
    return $old_value;
}

// Multisite Super Admin protection
if ( is_multisite() ) {
    add_action( 'granted_super_admin', 'vanguard_ap_block_unauthorized_super_admin', 10, 1 );
}
function vanguard_ap_block_unauthorized_super_admin( $user_id ) {
    $user_id = (int) $user_id;
    if ( vanguard_ap_internal_op() || vanguard_ap_is_current_user_authorized() ) {
        return;
    }
    vanguard_ap_run_internal( function() use ( $user_id ) {
        if ( function_exists( 'revoke_super_admin' ) ) {
            revoke_super_admin( $user_id );
        }
    } );
    vanguard_ap_log_audit(
        'unauthorized_super_admin_blocked',
        sprintf(
            /* translators: %d: User ID */
            __( 'Blocked and revoked unauthorized Super Admin promotion for user ID %d.', 'vanguard-admin-protection' ),
            $user_id
        ),
        (int) get_current_user_id(),
        array( 'target_user' => $user_id )
    );
    vanguard_ap_notify_admins(
        __( 'Critical Security: Super Admin Promotion Blocked', 'vanguard-admin-protection' ),
        __( 'An unauthorized Super Admin promotion was detected and automatically revoked.', 'vanguard-admin-protection' )
    );
}
