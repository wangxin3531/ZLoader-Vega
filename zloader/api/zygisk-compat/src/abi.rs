use std::marker::PhantomPinned;
use std::ptr;
use jni_sys::{jboolean, jint, jintArray, jlong, jobjectArray, jstring};
use common::zygote::SpecializeArgs;
use crate::debug;

#[macro_export]
macro_rules! compat {
    ($sdk_var: expr; $( $min: literal, $idx: literal );*) => {
        { $( if $sdk_var >= $min { $idx } else )* { unreachable!() } }
    };
}

#[repr(C)]
#[derive(Copy, Clone)]
struct AppSpecializeArgsV1 {
    // required arguments
    uid: *mut jint,
    gid: *mut jint,
    gids: *mut jintArray,
    runtime_flags: *mut jint,
    mount_external: *mut jint,
    se_info: *mut jstring,
    nice_name: *mut jstring,
    instruction_set: *mut jstring,
    app_data_dir: *mut jstring,
    
    // optional arguments
    is_child_zygote: *mut jboolean,
    is_top_app: *mut jboolean,
    pkg_data_info_list: *mut jobjectArray,
    whitelisted_data_info_list: *mut jobjectArray,
    mount_data_dirs: *mut jboolean,
    mount_storage_dirs: *mut jboolean,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct AppSpecializeArgsV3 {
    // required arguments
    uid: *mut jint,
    gid: *mut jint,
    gids: *mut jintArray,
    runtime_flags: *mut jint,
    rlimits: *mut jobjectArray,
    mount_external: *mut jint,
    se_info: *mut jstring,
    nice_name: *mut jstring,
    instruction_set: *mut jstring,
    app_data_dir: *mut jstring,

    // optional arguments
    fds_to_ignore: *mut jintArray,
    is_child_zygote: *mut jboolean,
    is_top_app: *mut jboolean,
    pkg_data_info_list: *mut jobjectArray,
    whitelisted_data_info_list: *mut jobjectArray,
    mount_data_dirs: *mut jboolean,
    mount_storage_dirs: *mut jboolean
}

#[repr(C)]
pub union AppSpecializeArgs {
    v1: AppSpecializeArgsV1,
    v3: AppSpecializeArgsV3,
}

impl AppSpecializeArgs {
    pub fn new(args: &SpecializeArgs, api: libc::c_long) -> Self {
        match api { 
            1 ..= 2 => {
                Self {
                    v1: AppSpecializeArgsV1 {
                        uid: args.uid,
                        gid: args.gid,
                        gids: args.gids,
                        runtime_flags: args.runtime_flags,
                        mount_external: args.mount_external,
                        se_info: args.managed_se_info,
                        nice_name: args.managed_nice_name,
                        instruction_set: args.managed_instruction_set,
                        app_data_dir: args.managed_app_data_dir,
                        is_child_zygote: args.is_child_zygote,
                        is_top_app: args.is_top_app,
                        pkg_data_info_list: args.pkg_data_info_list,
                        whitelisted_data_info_list: args.allowlisted_data_info_list,
                        mount_data_dirs: args.mount_data_dirs,
                        mount_storage_dirs: args.mount_storage_dirs,
                    }
                }
            }
            3 ..= 4 => {
                Self {
                    v3: {
                        AppSpecializeArgsV3 {
                            uid: args.uid,
                            gid: args.gid,
                            gids: args.gids,
                            runtime_flags: args.runtime_flags,
                            rlimits: args.rlimits,
                            mount_external: args.mount_external,
                            se_info: args.managed_se_info,
                            nice_name: args.managed_nice_name,
                            instruction_set: args.managed_instruction_set,
                            app_data_dir: args.managed_app_data_dir,
                            fds_to_ignore: ptr::null_mut(),
                            is_child_zygote: args.is_child_zygote,
                            is_top_app: args.is_top_app,
                            pkg_data_info_list: args.pkg_data_info_list,
                            whitelisted_data_info_list: args.allowlisted_data_info_list,
                            mount_data_dirs: args.mount_data_dirs,
                            mount_storage_dirs: args.mount_storage_dirs,
                        }
                    }
                }
            }
            _ => unreachable!()
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct ServerSpecializeArgsV1 {
    uid: *mut jint,
    gid: *mut jint,
    gids: *mut jintArray,
    runtime_flags: *mut jint,
    permitted_capabilities: *mut jlong,
    effective_capabilities: *mut jlong,
}

#[repr(C)]
pub union ServerSpecializeArgs {
    v1: ServerSpecializeArgsV1,
}

impl ServerSpecializeArgs {
    pub fn new(args: &SpecializeArgs, api: libc::c_long) -> Self {
        match api {
            1 ..= 4 => {
                Self {
                    v1: ServerSpecializeArgsV1 {
                        uid: args.uid,
                        gid: args.gid,
                        gids: args.gids,
                        runtime_flags: args.runtime_flags,
                        permitted_capabilities: args.permitted_capabilities,
                        effective_capabilities: args.effective_capabilities,
                    }
                }
            }
            _ => unreachable!()
        }
    }
}

type ModuleImpl = libc::c_void;

#[repr(C)]
pub struct ModuleAbi {
    pub version: libc::c_long,
    pub imp: *const ModuleImpl,
    pub pras: fn(*const ModuleImpl, *const AppSpecializeArgs),
    pub poas: fn(*const ModuleImpl, *const AppSpecializeArgs),
    pub prss: fn(*const ModuleImpl, *const ServerSpecializeArgs),
    pub poss: fn(*const ModuleImpl, *const ServerSpecializeArgs)
}

impl ModuleAbi {
    fn is_valid(&self) -> bool {
        if self.version < 1 || self.version > 4 {
            return false
        }
        
        if self.imp.is_null() {
            return false
        }
        
        (self.pras as usize) != 0
            && (self.poas as usize) != 0
            && (self.prss as usize) != 0
            && (self.poss as usize) != 0
    }
}

#[repr(C)]
pub struct ApiAbi {
    pub module_abi: *const ModuleAbi,
    register_module: fn(*mut ApiAbi, *const ModuleAbi) -> bool,
    api: [usize; 16],
    _pin: PhantomPinned
}

impl ApiAbi {
    pub fn new() -> Self {
        Self {
            module_abi: ptr::null(),
            register_module: ApiAbi::register,
            api: [0usize; 16],
            _pin: PhantomPinned
        }
    }
    
    fn register(api_abi: *mut ApiAbi, module_abi: *const ModuleAbi) -> bool {
        let api = match unsafe { api_abi.as_mut() } {
            Some(abi) => abi,
            None => return false,
        };
        
        let module = match unsafe { module_abi.as_ref() } {
            Some(abi) => abi,
            None => return false,
        };
        
        if !module.is_valid() {
            return false
        }
        
        api.module_abi = module;

        debug!("register module: 0x{:x} api_version={}", module_abi as usize, module.version);
        
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    fn app_pre(_imp: *const ModuleImpl, _args: *const AppSpecializeArgs) {}
    fn app_post(_imp: *const ModuleImpl, _args: *const AppSpecializeArgs) {}
    fn server_pre(_imp: *const ModuleImpl, _args: *const ServerSpecializeArgs) {}
    fn server_post(_imp: *const ModuleImpl, _args: *const ServerSpecializeArgs) {}

    fn valid_module(version: libc::c_long) -> ModuleAbi {
        ModuleAbi {
            version,
            imp: 0x1000usize as *const ModuleImpl,
            pras: app_pre,
            poas: app_post,
            prss: server_pre,
            poss: server_post,
        }
    }

    #[test]
    fn abi_struct_sizes_match_c_layout() {
        assert_eq!(size_of::<AppSpecializeArgsV1>(), 15 * size_of::<usize>());
        assert_eq!(size_of::<AppSpecializeArgsV3>(), 17 * size_of::<usize>());
        assert_eq!(size_of::<ServerSpecializeArgsV1>(), 6 * size_of::<usize>());
        assert_eq!(size_of::<ModuleAbi>(), size_of::<libc::c_long>() + 5 * size_of::<usize>());
    }

    #[test]
    fn app_specialize_args_dispatches_v1_v2_and_v3_v4() {
        let mut args = SpecializeArgs::default();
        args.uid = 0x1001usize as *mut jint;
        args.gid = 0x1002usize as *mut jint;
        args.runtime_flags = 0x1003usize as *mut jint;
        args.rlimits = 0x1004usize as *mut jobjectArray;
        for api in [1, 2] {
            let out = AppSpecializeArgs::new(&args, api);
            let v1 = unsafe { out.v1 };
            assert_eq!(v1.uid, args.uid, "api={api} 必须走 v1");
            assert_eq!(v1.gid, args.gid);
            assert_eq!(v1.runtime_flags, args.runtime_flags);
        }
        for api in [3, 4] {
            let out = AppSpecializeArgs::new(&args, api);
            let v3 = unsafe { out.v3 };
            assert_eq!(v3.uid, args.uid, "api={api} 必须走 v3");
            assert_eq!(v3.gid, args.gid);
            assert_eq!(v3.runtime_flags, args.runtime_flags);
            assert_eq!(v3.rlimits, args.rlimits);
            assert!(v3.fds_to_ignore.is_null(), "v3 的 fds_to_ignore 默认必须为空");
        }
    }

    #[test]
    fn server_specialize_args_dispatches_v1_to_v4() {
        let mut args = SpecializeArgs::default();
        args.uid = 0x2001usize as *mut jint;
        args.gid = 0x2002usize as *mut jint;
        args.runtime_flags = 0x2003usize as *mut jint;
        args.permitted_capabilities = 0x2004usize as *mut jlong;
        args.effective_capabilities = 0x2005usize as *mut jlong;
        for api in 1..=4 {
            let out = ServerSpecializeArgs::new(&args, api);
            let v1 = unsafe { out.v1 };
            assert_eq!(v1.uid, args.uid);
            assert_eq!(v1.gid, args.gid);
            assert_eq!(v1.runtime_flags, args.runtime_flags);
            assert_eq!(v1.permitted_capabilities, args.permitted_capabilities);
            assert_eq!(v1.effective_capabilities, args.effective_capabilities);
        }
    }

    #[test]
    fn module_abi_is_valid_uses_logical_nonzero_not_bitwise_and() {
        for version in 1..=4 {
            let module = valid_module(version);
            assert!(module.is_valid(), "version={version} 的合法模块必须通过");
        }
        let mut bad_version = valid_module(1);
        bad_version.version = 0;
        assert!(!bad_version.is_valid());
        bad_version.version = 5;
        assert!(!bad_version.is_valid());
        let mut null_imp = valid_module(2);
        null_imp.imp = ptr::null();
        assert!(!null_imp.is_valid());
    }

    #[test]
    fn api_abi_register_rejects_null_and_accepts_valid_module() {
        let mut api = ApiAbi::new();
        let module = valid_module(3);
        assert!(!ApiAbi::register(ptr::null_mut(), &module));
        assert!(!ApiAbi::register(&mut api, ptr::null()));
        let mut bad = valid_module(99);
        assert!(!ApiAbi::register(&mut api, &bad));
        assert!(ApiAbi::register(&mut api, &module));
        assert_eq!(api.module_abi, &module as *const ModuleAbi);
        // 畸形版本再次注册必须被拒绝，不能覆盖已验证句柄。
        bad.version = 4;
        bad.imp = ptr::null();
        assert!(!ApiAbi::register(&mut api, &bad));
    }
}
