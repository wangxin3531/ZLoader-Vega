#[macro_export]
#[allow(clippy::crate_in_macro_def)]
macro_rules! info {
    ($fmt: literal $( ,$args: expr )*) => {
        log::info!(concat!("[{}] ", $fmt), ::std::process::id(), $( $args ),*);
    };
}

#[macro_export]
#[allow(clippy::crate_in_macro_def)]
macro_rules! debug {
    ($fmt: literal $( ,$args: expr )*) => {
        log::debug!(concat!("[{}] ", $fmt), ::std::process::id(), $( $args ),*);
    };
}
