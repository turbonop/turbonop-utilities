//! A pointer to an object with a vtable, and an interface's methods from a
//! table of them.

use std::ffi::c_void;
use std::marker::PhantomData;
use std::ptr::NonNull;

use crate::{Error, Handle, Token};

/// An `HRESULT`: negative if the call failed.
pub type HResult = i32;

/// Success (`S_OK`).
pub const S_OK: HResult = 0;

/// The object hasn't the interface asked for (`E_NOINTERFACE`, from the
/// Windows SDK's `winerror.h`).
pub const E_NOINTERFACE: HResult = 0x8000_4002_u32.cast_signed();

/// `IUnknown`'s methods' slots, first in every COM object's vtable (COM's
/// binary standard): `QueryInterface`, `AddRef`, `Release`.
const QUERY_INTERFACE_SLOT: usize = 0;
/// `AddRef`'s slot: see [`QUERY_INTERFACE_SLOT`].
const ADD_REFERENCE_SLOT: usize = 1;
/// `Release`'s slot: see [`QUERY_INTERFACE_SLOT`].
const RELEASE_SLOT: usize = 2;

/// An interface's identifier (or a class's).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guid(u32, u16, u16, [u8; 8]);

impl Guid {
    /// The one whose digits, as its text has them, are those of `digits`.
    pub const fn new(digits: u128) -> Guid {
        let [a, b, c, d, e, f, g, h, rest @ ..] = digits.to_be_bytes();
        Guid(
            u32::from_be_bytes([a, b, c, d]),
            u16::from_be_bytes([e, f]),
            u16::from_be_bytes([g, h]),
            rest,
        )
    }
}

/// An interface an object can be asked for.
pub trait Interface {
    /// Its identifier (`IID`), which `QueryInterface` is given.
    const ID: Guid;
}

/// A reference to an object that has the interface `I`.
///
/// Dropped, it's kept: only [`Com::release`] lets go, so that every release
/// is written where link.exe makes it.
pub struct Com<I> {
    object: NonNull<c_void>,
    interface: PhantomData<I>,
}

/// `IUnknown::QueryInterface`: the object's interface asked for, with a
/// reference for the caller.
pub type QueryInterface =
    unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult;
type Count = unsafe extern "system" fn(*mut c_void) -> u32;

impl<I> Com<I> {
    /// The object at `object`; `None` if there is none.
    ///
    /// # Safety
    ///
    /// It has the interface `I`, as `interface::tables` describes it, and
    /// the caller a reference to it, which becomes the result's.
    pub unsafe fn new(object: *mut c_void) -> Option<Com<I>> {
        Some(Com {
            object: NonNull::new(object)?,
            interface: PhantomData,
        })
    }

    /// The object's address, as its methods take it (`this`).
    pub fn as_ptr(&self) -> *mut c_void {
        self.object.as_ptr()
    }

    /// The method in slot `slot` of the vtable, as an `F`.
    ///
    /// # Safety
    ///
    /// `F` is that method's type.
    pub unsafe fn method<F: Copy>(&self, slot: usize) -> F {
        const { assert!(size_of::<F>() == size_of::<usize>()) };
        // SAFETY: an object begins with its vtable's address, and the slot
        // is in the table and an `F` (the caller's).
        unsafe {
            let vtable = self.object.cast::<*const usize>().read();
            vtable.add(slot).cast::<F>().read()
        }
    }

    /// The object's interface `J`.
    pub fn query<J: Interface>(&self) -> Result<Com<J>, Error> {
        let mut out = std::ptr::null_mut();
        // SAFETY: `QueryInterface`, in every COM object's vtable; what it
        // gives has the interface it was asked for, with a reference for
        // the caller.
        let (result, object) = unsafe {
            let query = self.method::<QueryInterface>(QUERY_INTERFACE_SLOT);
            let result = query(self.as_ptr(), &J::ID, &raw mut out);
            (result, if result < 0 { None } else { Com::new(out) })
        };
        object.ok_or(Error::Failed {
            what: "QueryInterface",
            result,
        })
    }

    /// Another reference to the object.
    pub fn add_reference(&self) -> Com<I> {
        // SAFETY: `AddRef`, in every COM object's vtable.
        unsafe { self.method::<Count>(ADD_REFERENCE_SLOT)(self.as_ptr()) };
        Com {
            object: self.object,
            interface: PhantomData,
        }
    }

    /// Lets the object go.
    pub fn release(self) {
        // SAFETY: `Release`, in every COM object's vtable; `self`, the
        // reference let go, is used no more.
        unsafe { self.method::<Count>(RELEASE_SLOT)(self.as_ptr()) };
    }
}

/// What can be given to a method: as `Raw`, which is what it takes.
pub trait Given {
    type Raw;

    /// (What it points at is borrowed from the method's caller, so it
    /// outlives the call.)
    fn raw(self) -> Self::Raw;
}

/// What a method can give, through a pointer to a `Raw`.
pub trait Taken: Sized {
    type Raw;

    /// What's there before the call.
    const EMPTY: Self::Raw;

    /// What a call that succeeded left there; `None` if that's nothing, and
    /// there should have been something.
    ///
    /// # Safety
    ///
    /// A method whose table says it gives a `Self` left it there.
    unsafe fn take(raw: Self::Raw) -> Option<Self>;
}

/// What is given, and taken, as it is.
macro_rules! plain {
    ($($ty:ty = $empty:expr),* $(,)?) => {$(
        impl Given for $ty {
            type Raw = $ty;
            fn raw(self) -> $ty {
                self
            }
        }
        impl Taken for $ty {
            type Raw = $ty;
            const EMPTY: $ty = $empty;
            unsafe fn take(raw: $ty) -> Option<$ty> {
                Some(raw)
            }
        }
    )*};
}

plain! {
    u8 = 0,
    u16 = 0,
    u32 = 0,
    i32 = 0,
    Handle = Handle::NONE,
    Token = Token::NONE,
    *const u8 = std::ptr::null(),
    *const u16 = std::ptr::null(),
}

impl<I> Given for &Com<I> {
    type Raw = *mut c_void;
    fn raw(self) -> *mut c_void {
        self.as_ptr()
    }
}

impl<I> Taken for Com<I> {
    type Raw = *mut c_void;
    const EMPTY: *mut c_void = std::ptr::null_mut();
    unsafe fn take(raw: *mut c_void) -> Option<Com<I>> {
        // SAFETY: the caller's.
        unsafe { Com::new(raw) }
    }
}

/// An object, if there is one.
impl<I> Taken for Option<Com<I>> {
    type Raw = *mut c_void;
    const EMPTY: *mut c_void = std::ptr::null_mut();
    unsafe fn take(raw: *mut c_void) -> Option<Option<Com<I>>> {
        // SAFETY: the caller's.
        Some(unsafe { Com::new(raw) })
    }
}

/// A string as the interfaces take it: UTF-16, NUL-terminated (a path as it
/// is, though it isn't valid Unicode).
pub struct Wide(Vec<u16>);

impl Wide {
    /// `text`, as the interfaces take it.
    pub fn new(text: impl AsRef<std::ffi::OsStr>) -> Wide {
        use std::os::windows::ffi::OsStrExt;
        Wide(text.as_ref().encode_wide().chain(Some(0)).collect())
    }

    /// Where its first unit is: valid while it is.
    pub fn as_ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }
}

impl Given for &Wide {
    type Raw = *const u16;
    fn raw(self) -> *const u16 {
        self.as_ptr()
    }
}

/// Memory a method reads or writes: how much is another parameter's to say,
/// so the methods that take one are `unsafe`.
pub struct Memory<T>(pub *mut T);

impl<T> Given for Memory<T> {
    type Raw = *mut T;
    fn raw(self) -> *mut T {
        self.0
    }
}

/// An interface's methods, as functions of a [`Com`] to it, from a table of
/// them. A line of it:
///
/// ```text
/// 10: fn section(number: u32) -> (section: Com<IObjectContrib>) = "GetContribForISec";
/// ```
///
/// is the method in slot 10 of the vtable (the three of `IUnknown`
/// included), `HRESULT GetContribForISec(DWORD, IObjectContrib**)`: what it's
/// given ([`Given`]), then where to put what it gives ([`Taken`]). The
/// function returns that, or an error if the call fails. (What a method is
/// given after that is in a third list, after `and`.)
///
/// A line that is wrong is undefined behaviour when its function is called.
/// Those whose safety also depends on what they are given are in an `unsafe`
/// block.
macro_rules! interface {
    (
        $(#[$doc:meta])*
        $interface:ident $(($id:literal))? {
            $($safe:tt)*
        }
        $(unsafe { $($unsafe:tt)* })?
    ) => {
        $(#[$doc])*
        pub enum $interface {}
        $(impl Interface for $interface {
            const ID: Guid = Guid::new($id);
        })?
        impl Com<$interface> {
            interface!(@methods [pub] $($safe)*);
            $(interface!(@methods [pub unsafe] $($unsafe)*);)?
        }
    };
    (@methods $visibility:tt $(
        $(#[$doc:meta])*
        $slot:literal: fn $method:ident($($given:ident: $given_ty:ty),*)
            -> ($($taken:ident: $taken_ty:ty),*)
            $(and ($($last:ident: $last_ty:ty),*))?
            = $name:literal;
    )*) => {$(
        interface!(@method $visibility
            [$(#[$doc])*]
            $slot $method ($($given: $given_ty),*) ($($taken: $taken_ty),*)
            ($($($last: $last_ty),*)?) $name);
    )*};
    (@method [$($visibility:tt)*] [$($doc:tt)*] $slot:literal $method:ident
        ($($given:ident: $given_ty:ty),*)
        ($($taken:ident: $taken_ty:ty),*)
        ($($last:ident: $last_ty:ty),*)
        $name:literal
    ) => {
        $($doc)*
        #[allow(unused_parens)]
        $($visibility)* fn $method(
            &self,
            $($given: $given_ty,)*
            $($last: $last_ty,)*
        ) -> Result<($($taken_ty),*), Error> {
            $(let mut $taken = <$taken_ty as Taken>::EMPTY;)*
            // SAFETY: the method's type is what the table says; what it's
            // given outlives the call, and what it gives has its place.
            let result = unsafe {
                self.method::<unsafe extern "system" fn(
                    *mut c_void,
                    $(<$given_ty as Given>::Raw,)*
                    $(*mut <$taken_ty as Taken>::Raw,)*
                    $(<$last_ty as Given>::Raw,)*
                ) -> HResult>($slot)(
                    self.as_ptr(),
                    $(Given::raw($given),)*
                    $(&raw mut $taken,)*
                    $(Given::raw($last),)*
                )
            };
            let failed = Error::Failed { what: $name, result };
            if result < 0 {
                return Err(failed);
            }
            $(
                // SAFETY: what the method left there.
                let Some($taken) = (unsafe { <$taken_ty as Taken>::take($taken) }) else {
                    return Err(failed);
                };
            )*
            Ok(($($taken),*))
        }
    };
}
pub(super) use interface;

#[cfg(test)]
mod tests {
    use super::*;

    /// A GUID's fields are its text's, from left to right.
    #[test]
    fn guids_read_as_they_are_written() {
        assert_eq!(
            Guid::new(0x0cb3_fe38_d9a5_4dab_ac9b_d6b6_2226_53c2),
            Guid(
                0x0cb3_fe38,
                0xd9a5,
                0x4dab,
                [0xac, 0x9b, 0xd6, 0xb6, 0x22, 0x26, 0x53, 0xc2],
            )
        );
    }
}
