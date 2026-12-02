//! 从 mangled 符号名里提取**参数类型序列**。
//!
//! 只做一件事：把 `_ZN...SpecializeCommonEP7_JNIEnvjjPKj...` 变成
//! `["_JNIEnv*", "unsigned int", "unsigned int", ...]`。
//!
//! 为什么不自己按字符切 mangled 名：Itanium ABI 里有 `S7_` 这类替换、
//! `P7_JNIEnv` 这类复合类型，手写解析器迟早出错。这里复用 `cpp_demangle`
//! 的结构化输出 —— 它按 `(` / 类型 / `,` / `)` 逐段回调，正好是我们要的粒度。
//!
//! 该模块只在 `demangle` feature 下编译：bridge / lsposed-loader 不需要它，
//! 不把 cpp_demangle 链进每个 .so。

use std::fmt;

use cpp_demangle::{DemangleOptions, DemangleWrite, Symbol};

/// 收集参数类型串的 `DemangleWrite` 实现。
#[derive(Default)]
pub struct ArgSignature {
    cur: String,
    types: Vec<String>,
    in_args: bool,
    done: bool,
}

impl DemangleWrite for ArgSignature {
    fn write_string(&mut self, s: &str) -> fmt::Result {
        let t = s.trim();

        if !self.in_args {
            // 函数名之后第一个 `(` 才是参数表；之前的 `(...)` 是 ctor/dtor 修饰，
            // SpecializeCommon 没有这种情况，这里只认第一个。
            if t == "(" {
                self.in_args = true;
            }
            return Ok(());
        }

        if self.done {
            return Ok(());
        }

        match t {
            "," => {
                self.types.push(self.cur.trim().to_string());
                self.cur.clear();
            }
            ")" => {
                let last = self.cur.trim();
                if !last.is_empty() {
                    self.types.push(last.to_string());
                }
                self.done = true;
            }
            other => {
                // cpp_demangle 的结构化输出会把 `unsigned int` 和 `const*` 拆成两次
                // 回调，直接拼接会得到 `unsigned intconst*`（读日志时很别扭）。
                // 这里只在 `const` 前补一个空格，不影响任何类型判定。
                if !self.cur.is_empty()
                    && !self.cur.ends_with(' ')
                    && other.starts_with("const")
                {
                    self.cur.push(' ');
                }
                self.cur.push_str(other);
            }
        }

        Ok(())
    }
}

/// 解析 mangled 名，返回参数类型序列（demangle 后的形式）。
///
/// 解析失败返回 `Err`，调用方应把它当作"签名校验失败"处理 —— 绝不 panic。
pub fn signature_of(sym: &str) -> Result<Vec<String>, String> {
    let sym = Symbol::new(sym).map_err(|e| format!("bad mangled name: {e}"))?;
    let mut collector = ArgSignature::default();
    sym.structured_demangle(&mut collector, &DemangleOptions::default())
        .map_err(|e| format!("demangle failed: {e}"))?;

    if !collector.done {
        // 没有闭合的 `)`：符号可能被截断。把已收集的部分返回，让上层比对去判断。
        if !collector.cur.trim().is_empty() {
            collector.types.push(collector.cur.trim().to_string());
        }
    }

    Ok(collector.types)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zygote::ArgCheck;

    /// Android 15（SDK 35）22 参的真实符号 —— 由 NDK clang++ 对
    /// AOSP `app_main.cpp` 的 `SpecializeCommon` 原型编译后 `llvm-nm` 得到。
    const SYM_22: &str = "_ZN12_GLOBAL__N_116SpecializeCommonEP7_JNIEnvjjPKjiP13_jobjectArrayllliPKcS7_bbS7_S7_bS5_S5_bbb";

    /// Android 12–14（SDK 31–34）20 参。
    const SYM_20: &str = "_ZN12_GLOBAL__N_118SpecializeCommon20EP7_JNIEnvjjPKjiP13_jobjectArraylliPKcS7_bbS7_S7_bS5_S5_bb";

    #[test]
    fn counts_22_params() {
        let t = signature_of(SYM_22).expect("parse");
        assert_eq!(t.len(), 22, "types = {t:?}");
    }

    #[test]
    fn counts_20_params() {
        let t = signature_of(SYM_20).expect("parse");
        assert_eq!(t.len(), 20, "types = {t:?}");
    }

    #[test]
    fn first_slots_of_22() {
        let t = signature_of(SYM_22).expect("parse");
        assert_eq!(t[0], "_JNIEnv*");
        assert_eq!(t[1], "unsigned int");
        assert_eq!(t[2], "unsigned int");
        assert_eq!(t[3], "unsigned int const*");
        assert_eq!(t[4], "int");
        assert_eq!(t[5], "_jobjectArray*");
        assert_eq!(t[6], "long");
        assert_eq!(t[9], "int");
        assert_eq!(t[10], "char const*");
        assert_eq!(t[12], "bool");
        assert_eq!(t[21], "bool");
    }

    #[test]
    fn substitution_is_expanded() {
        // 符号里第 18/19 个参数是 `S5_`（替换），demangle 后必须展开成 _jobjectArray*
        let t = signature_of(SYM_22).expect("parse");
        assert_eq!(t[17], "_jobjectArray*");
        assert_eq!(t[18], "_jobjectArray*");
    }

    #[test]
    fn core_signature_accepts_real_symbols() {
        use crate::zygote::core_signature_matches;
        let t22 = signature_of(SYM_22).expect("parse");
        assert!(core_signature_matches(&t22, 35));
        assert!(core_signature_matches(&t22, 37));

        let t20 = signature_of(SYM_20).expect("parse");
        for sdk in 31..=34 {
            assert!(core_signature_matches(&t20, sdk));
        }
        // 20 参符号不能通过 22 参校验
        assert!(!core_signature_matches(&t20, 35));
    }

    #[test]
    fn trailing_param_is_tolerated_on_sdk37() {
        // 模拟 Android 17 在尾部追加一个 bool
        let with_tail = format!("{SYM_22}b");
        let t = signature_of(&with_tail).expect("parse");
        assert_eq!(t.len(), 23);
        assert!(crate::zygote::core_signature_matches(&t, 37));
        assert_eq!(
            crate::zygote::check_argc(37, t.len(), true),
            ArgCheck::PassForwardCompat
        );
    }

    #[test]
    fn bad_symbol_is_err_not_panic() {
        assert!(signature_of("not-a-mangled-name").is_err());
        assert!(signature_of("").is_err());
    }
}
