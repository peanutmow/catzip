// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The Windows API, by hand, with no crate in between.
//!
//! Every declaration here is the documented signature of a real function in
//! user32, comctl32, gdi32, shell32, comdlg32, advapi32 or kernel32, and every
//! constant is the value from the SDK headers. Nothing in this file is a
//! convenience wrapper: the window code calls these, and the only `unsafe` in
//! the three packages under `studio/` is here and in the calls that use it.
//!
//! Hand-written rather than generated because the alternative is a dependency
//! tree for a program that needs about a hundred entry points, and because a
//! hand-written declaration is one a reviewer can check against the header.

#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::ffi::c_void;

pub type HWND = *mut c_void;
pub type HINSTANCE = *mut c_void;
pub type HMENU = *mut c_void;
pub type HICON = *mut c_void;
pub type HCURSOR = *mut c_void;
pub type HBRUSH = *mut c_void;
pub type HANDLE = *mut c_void;
pub type HMODULE = *mut c_void;
pub type PCSTR = *const u8;
pub type HBITMAP = *mut c_void;
pub type HFONT = *mut c_void;
pub type HACCEL = *mut c_void;
pub type HDC = *mut c_void;
pub type HGDIOBJ = *mut c_void;
pub type HIMAGELIST = *mut c_void;
pub type HKEY = *mut c_void;
pub type LPARAM = isize;
pub type WPARAM = usize;
pub type LRESULT = isize;
pub type HRESULT = i32;
pub type LPCWSTR = *const u16;
pub type BOOL = i32;
pub type UINT = u32;
pub type DWORD = u32;
pub type ATOM = u16;
pub type WCHAR = u16;

pub const NULL_HWND: HWND = std::ptr::null_mut();

// ------------------------------------------------------------------ structs

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
pub struct WNDCLASSEXW {
    pub cbSize: UINT,
    pub style: UINT,
    pub lpfnWndProc: Option<unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT>,
    pub cbClsExtra: i32,
    pub cbWndExtra: i32,
    pub hInstance: HINSTANCE,
    pub hIcon: HICON,
    pub hCursor: HCURSOR,
    pub hbrBackground: HBRUSH,
    pub lpszMenuName: *const WCHAR,
    pub lpszClassName: *const WCHAR,
    pub hIconSm: HICON,
}

#[repr(C)]
#[derive(Default)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: UINT,
    pub wParam: WPARAM,
    pub lParam: LPARAM,
    pub time: DWORD,
    pub pt: POINT,
    pub lPrivate: DWORD,
}

#[repr(C)]
pub struct INITCOMMONCONTROLSEX {
    pub dwSize: DWORD,
    pub dwICC: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LOGFONTW {
    pub lfHeight: i32,
    pub lfWidth: i32,
    pub lfEscapement: i32,
    pub lfOrientation: i32,
    pub lfWeight: i32,
    pub lfItalic: u8,
    pub lfUnderline: u8,
    pub lfStrikeOut: u8,
    pub lfCharSet: u8,
    pub lfOutPrecision: u8,
    pub lfClipPrecision: u8,
    pub lfQuality: u8,
    pub lfPitchAndFamily: u8,
    pub lfFaceName: [WCHAR; 32],
}

impl Default for LOGFONTW {
    fn default() -> Self {
        LOGFONTW {
            lfHeight: 0,
            lfWidth: 0,
            lfEscapement: 0,
            lfOrientation: 0,
            lfWeight: 0,
            lfItalic: 0,
            lfUnderline: 0,
            lfStrikeOut: 0,
            lfCharSet: 0,
            lfOutPrecision: 0,
            lfClipPrecision: 0,
            lfQuality: 0,
            lfPitchAndFamily: 0,
            lfFaceName: [0; 32],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NONCLIENTMETRICSW {
    pub cbSize: UINT,
    pub iBorderWidth: i32,
    pub iScrollWidth: i32,
    pub iScrollHeight: i32,
    pub iCaptionWidth: i32,
    pub iCaptionHeight: i32,
    pub lfCaptionFont: LOGFONTW,
    pub iSmCaptionWidth: i32,
    pub iSmCaptionHeight: i32,
    pub lfSmCaptionFont: LOGFONTW,
    pub iMenuWidth: i32,
    pub iMenuHeight: i32,
    pub lfMenuFont: LOGFONTW,
    pub lfStatusFont: LOGFONTW,
    pub lfMessageFont: LOGFONTW,
    pub iPaddedBorderWidth: i32,
}

impl Default for NONCLIENTMETRICSW {
    fn default() -> Self {
        // SAFETY: a POD struct of integers and fixed arrays; all-zero is a valid
        // value and Windows overwrites it.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct HIGHCONTRASTW {
    pub cbSize: UINT,
    pub dwFlags: DWORD,
    pub lpszDefaultScheme: *mut WCHAR,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct ACCEL {
    pub fVirt: u8,
    pub key: u16,
    pub cmd: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LVCOLUMNW {
    pub mask: UINT,
    pub fmt: i32,
    pub cx: i32,
    pub pszText: *mut WCHAR,
    pub cchTextMax: i32,
    pub iSubItem: i32,
    pub iImage: i32,
    pub iOrder: i32,
    pub cxMin: i32,
    pub cxDefault: i32,
    pub cxIdeal: i32,
}

impl Default for LVCOLUMNW {
    fn default() -> Self {
        LVCOLUMNW {
            mask: 0,
            fmt: 0,
            cx: 0,
            pszText: std::ptr::null_mut(),
            cchTextMax: 0,
            iSubItem: 0,
            iImage: 0,
            iOrder: 0,
            cxMin: 0,
            cxDefault: 0,
            cxIdeal: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LVITEMW {
    pub mask: UINT,
    pub iItem: i32,
    pub iSubItem: i32,
    pub state: UINT,
    pub stateMask: UINT,
    pub pszText: *mut WCHAR,
    pub cchTextMax: i32,
    pub iImage: i32,
    pub lParam: LPARAM,
    pub iIndent: i32,
    pub iGroupId: i32,
    pub cColumns: UINT,
    pub puColumns: *mut UINT,
    pub piColFmt: *mut i32,
    pub iGroup: i32,
}

impl Default for LVITEMW {
    fn default() -> Self {
        LVITEMW {
            mask: 0,
            iItem: 0,
            iSubItem: 0,
            state: 0,
            stateMask: 0,
            pszText: std::ptr::null_mut(),
            cchTextMax: 0,
            iImage: 0,
            lParam: 0,
            iIndent: 0,
            iGroupId: 0,
            cColumns: 0,
            puColumns: std::ptr::null_mut(),
            piColFmt: std::ptr::null_mut(),
            iGroup: 0,
        }
    }
}

/// The paint state `BeginPaint` fills in.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PAINTSTRUCT {
    pub hdc: HDC,
    pub fErase: BOOL,
    pub rcPaint: RECT,
    pub fRestore: BOOL,
    pub fIncUpdate: BOOL,
    pub rgbReserved: [u8; 32],
}

impl Default for PAINTSTRUCT {
    fn default() -> Self {
        PAINTSTRUCT {
            hdc: std::ptr::null_mut(),
            fErase: 0,
            rcPaint: RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            fRestore: 0,
            fIncUpdate: 0,
            rgbReserved: [0; 32],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TBBUTTON {
    pub iBitmap: i32,
    pub idCommand: i32,
    pub fsState: u8,
    pub fsStyle: u8,
    pub bReserved: [u8; 2],
    pub dwData: usize,
    pub iString: isize,
}

#[repr(C)]
#[derive(Default)]
pub struct BITMAPINFOHEADER {
    pub biSize: DWORD,
    pub biWidth: i32,
    pub biHeight: i32,
    pub biPlanes: u16,
    pub biBitCount: u16,
    pub biCompression: DWORD,
    pub biSizeImage: DWORD,
    pub biXPelsPerMeter: i32,
    pub biYPelsPerMeter: i32,
    pub biClrUsed: DWORD,
    pub biClrImportant: DWORD,
}

#[repr(C)]
#[derive(Default)]
pub struct BITMAPINFO {
    pub bmiHeader: BITMAPINFOHEADER,
    pub bmiColors: [DWORD; 3],
}

#[repr(C)]
#[derive(Default)]
pub struct TBADDBITMAP {
    pub hInst: HINSTANCE,
    pub nID: usize,
}

#[repr(C)]
#[derive(Default)]
pub struct OPENFILENAMEW {
    pub lStructSize: DWORD,
    pub hwndOwner: HWND,
    pub hInstance: HINSTANCE,
    pub lpstrFilter: *const WCHAR,
    pub lpstrCustomFilter: *mut WCHAR,
    pub nMaxCustFilter: DWORD,
    pub nFilterIndex: DWORD,
    pub lpstrFile: *mut WCHAR,
    pub nMaxFile: DWORD,
    pub lpstrFileTitle: *mut WCHAR,
    pub nMaxFileTitle: DWORD,
    pub lpstrInitialDir: *const WCHAR,
    pub lpstrTitle: *const WCHAR,
    pub Flags: DWORD,
    pub nFileOffset: u16,
    pub nFileExtension: u16,
    pub lpstrDefExt: *const WCHAR,
    pub lCustData: LPARAM,
    pub lpfnHook: *mut c_void,
    pub lpTemplateName: *const WCHAR,
    pub pvReserved: *mut c_void,
    pub dwReserved: DWORD,
    pub FlagsEx: DWORD,
}

#[repr(C)]
#[derive(Default)]
pub struct BROWSEINFOW {
    pub hwndOwner: HWND,
    pub pidlRoot: *mut c_void,
    pub pszDisplayName: *mut WCHAR,
    pub lpszTitle: *const WCHAR,
    pub ulFlags: UINT,
    pub lpfn: *mut c_void,
    pub lParam: LPARAM,
    pub iImage: i32,
}

// ------------------------------------------------------------------ constants

pub const CS_HREDRAW: UINT = 0x0002;
pub const CS_VREDRAW: UINT = 0x0001;
pub const WS_OVERLAPPEDWINDOW: DWORD = 0x00CF_0000;
pub const WS_CHILD: DWORD = 0x4000_0000;
pub const WS_VISIBLE: DWORD = 0x1000_0000;
pub const WS_TABSTOP: DWORD = 0x0001_0000;
pub const WS_BORDER: DWORD = 0x0080_0000;
pub const WS_VSCROLL: DWORD = 0x0020_0000;
pub const WS_HSCROLL: DWORD = 0x0010_0000;
pub const WS_CAPTION: DWORD = 0x00C0_0000;
pub const WS_SYSMENU: DWORD = 0x0008_0000;
pub const WS_POPUP: DWORD = 0x8000_0000;
pub const WS_GROUP: DWORD = 0x0002_0000;
pub const WS_DISABLED: DWORD = 0x0800_0000;
pub const WS_EX_CLIENTEDGE: DWORD = 0x0000_0200;
pub const WS_EX_DLGMODALFRAME: DWORD = 0x0000_0001;
pub const WS_CLIPCHILDREN: DWORD = 0x0200_0000;
pub const WS_CLIPSIBLINGS: DWORD = 0x0400_0000;
pub const WS_EX_CONTROLPARENT: DWORD = 0x0001_0000;
pub const ES_AUTOHSCROLL: DWORD = 0x0080;
pub const ES_AUTOVSCROLL: DWORD = 0x0040;
pub const ES_MULTILINE: DWORD = 0x0004;
pub const ES_READONLY: DWORD = 0x0800;
pub const ES_LEFT: DWORD = 0x0000;
pub const BS_PUSHBUTTON: DWORD = 0x0000_0000;
pub const BS_AUTOCHECKBOX: DWORD = 0x0000_0003;
pub const BS_GROUPBOX: DWORD = 0x0000_0007;
pub const BS_DEFPUSHBUTTON: DWORD = 0x0000_0001;
pub const SS_LEFT: DWORD = 0x0000_0000;
pub const SS_LEFTNOWORDWRAP: DWORD = 0x0000_000C;
pub const CBS_DROPDOWNLIST: DWORD = 0x0003;
pub const CBS_HASSTRINGS: DWORD = 0x0200;
pub const WS_EX_STATICEDGE: DWORD = 0x0002_0000;

pub const CW_USEDEFAULT: i32 = 0x8000_0000u32 as i32;
pub const SW_SHOW: i32 = 5;
pub const SW_SHOWNORMAL: i32 = 1;
pub const SW_HIDE: i32 = 0;
pub const WM_CREATE: UINT = 0x0001;
pub const WM_DESTROY: UINT = 0x0002;
pub const WM_SIZE: UINT = 0x0005;
pub const WM_SETFOCUS: UINT = 0x0007;
pub const WM_SETTEXT: UINT = 0x000C;
pub const WM_CLOSE: UINT = 0x0010;
pub const WM_QUIT: UINT = 0x0012;
pub const WM_COMMAND: UINT = 0x0111;
pub const WM_SYSCOMMAND: UINT = 0x0112;
pub const WM_INITMENUPOPUP: UINT = 0x0117;
pub const WM_MENUSELECT: UINT = 0x011F;
pub const WM_SETFONT: UINT = 0x0030;
pub const WM_GETFONT: UINT = 0x0031;
pub const WM_NOTIFY: UINT = 0x004E;
pub const WM_DROPFILES: UINT = 0x0233;
pub const WM_APP: UINT = 0x8000;
pub const WM_DPICHANGED: UINT = 0x02E0;
pub const WM_SETTINGCHANGE: UINT = 0x001A;
pub const WM_PAINT: UINT = 0x000F;
pub const WM_ERASEBKGND: UINT = 0x0014;
pub const WM_DRAWITEM: UINT = 0x002B;
pub const WM_CTLCOLOREDIT: UINT = 0x0133;
pub const WM_CTLCOLORLISTBOX: UINT = 0x0134;
pub const WM_CTLCOLORDLG: UINT = 0x0136;
pub const WM_SYSCHAR: UINT = 0x0106;
pub const GW_CHILD: UINT = 5;
pub const GW_HWNDNEXT: UINT = 2;
pub const WM_CTLCOLORSTATIC: UINT = 0x0138;
pub const WM_CTLCOLORBTN: UINT = 0x0135;
pub const WM_KEYDOWN: UINT = 0x0100;
pub const WM_KEYUP: UINT = 0x0101;
pub const WM_CHAR: UINT = 0x0102;
pub const BN_CLICKED: u16 = 0;
pub const CBN_SELCHANGE: u16 = 1;
pub const EN_CHANGE: u16 = 0x0300;
pub const STN_CLICKED: u16 = 0;
pub const IDOK: usize = 1;
pub const IDCANCEL: usize = 2;
pub const MB_OK: UINT = 0x0000;
pub const MB_YESNOCANCEL: UINT = 0x0000_0003;
pub const MB_ICONERROR: UINT = 0x0000_0010;
pub const MB_ICONINFORMATION: UINT = 0x0000_0040;
pub const MB_ICONWARNING: UINT = 0x0000_0030;
pub const MB_SETFOREGROUND: UINT = 0x0001_0000;
pub const MB_TOPMOST: UINT = 0x0004_0000;
pub const IDYES: usize = 6;
pub const IDNO: usize = 7;
pub const MF_STRING: UINT = 0x0000;
pub const MF_POPUP: UINT = 0x0010;
pub const MF_SEPARATOR: UINT = 0x0800;
pub const MF_CHECKED: UINT = 0x0008;
pub const MF_UNCHECKED: UINT = 0x0000;
pub const MF_BYCOMMAND: UINT = 0x0000;
pub const MF_GRAYED: UINT = 0x0001;
pub const MF_ENABLED: UINT = 0x0000;
pub const TPM_RETURNCMD: UINT = 0x0100;
pub const TPM_RIGHTBUTTON: UINT = 0x0002;
pub const TPM_LEFTALIGN: UINT = 0x0000;
pub const SM_CXVSCROLL: i32 = 2;
pub const SPI_GETNONCLIENTMETRICS: UINT = 0x0029;
pub const SPI_GETHIGHCONTRAST: UINT = 0x0042;
pub const SPI_SETHIGHCONTRAST: UINT = 0x0043;
pub const HCF_HIGHCONTRASTON: DWORD = 0x0000_0001;
pub const COLOR_SCROLLBAR: i32 = 0;
pub const COLOR_BACKGROUND: i32 = 1;
pub const COLOR_WINDOW: i32 = 5;

pub const COLOR_WINDOWTEXT: i32 = 8;
pub const COLOR_3DFACE: i32 = 15;
pub const COLOR_BTNFACE: i32 = 15;
pub const COLOR_3DSHADOW: i32 = 16;
pub const COLOR_BTNSHADOW: i32 = 16;
pub const COLOR_BTNTEXT: i32 = 18;
pub const COLOR_HIGHLIGHT: i32 = 13;
pub const COLOR_HIGHLIGHTTEXT: i32 = 14;
pub const COLOR_GRAYTEXT: i32 = 17;
pub const FVIRTKEY: u8 = 0x01;
pub const FCONTROL: u8 = 0x08;
pub const FSHIFT: u8 = 0x04;
pub const FALT: u8 = 0x10;
pub const GWLP_USERDATA: i32 = -21;
pub const GWL_STYLE: i32 = -16;
pub const SWP_NOZORDER: UINT = 0x0004;
pub const SWP_NOACTIVATE: UINT = 0x0010;
pub const SWP_FRAMECHANGED: UINT = 0x0020;
pub const HWND_TOP: HWND = std::ptr::null_mut();
pub const HWND_MESSAGE: HWND = -3isize as HWND;
pub const HKEY_CURRENT_USER: HKEY = 0x8000_0001u64 as usize as HKEY;
pub const KEY_WRITE: DWORD = 0x20006;
pub const REG_SZ: DWORD = 1;
pub const REG_OPTION_NON_VOLATILE: DWORD = 0;
pub const ERROR_SUCCESS: i32 = 0;
pub const ICC_LISTVIEW_CLASSES: DWORD = 0x0000_0001;
pub const ICC_BAR_CLASSES: DWORD = 0x0000_0004;
pub const ICC_PROGRESS_CLASS: DWORD = 0x0000_0020;
pub const ICC_STANDARD_CLASSES: DWORD = 0x0000_4000;

pub const ILC_COLOR16: UINT = 0x0010;
pub const ILC_COLOR32: UINT = 0x0020;
pub const DIB_RGB_COLORS: UINT = 0;
pub const ILC_MASK: UINT = 0x0001;
pub const TLIST: &str = "SysListView32";

// List view messages
pub const LVM_FIRST: UINT = 0x1000;
pub const LVM_INSERTCOLUMNW: UINT = LVM_FIRST + 97;
pub const LVM_INSERTITEMW: UINT = LVM_FIRST + 77;
pub const LVM_SETITEMW: UINT = LVM_FIRST + 76;
pub const LVM_SETITEMTEXTW: UINT = LVM_FIRST + 116;
pub const LVM_SETEXTENDEDLISTVIEWSTYLE: UINT = LVM_FIRST + 54;
pub const BS_OWNERDRAW: DWORD = 0x0000_000B;
pub const ODS_SELECTED: UINT = 0x0001;
pub const ODS_FOCUS: UINT = 0x0010;
pub const ODS_DISABLED: UINT = 0x0004;
pub const ODS_DEFAULT: UINT = 0x0020;
pub const DT_CENTER: UINT = 0x0000_0001;
pub const DT_CALCRECT: UINT = 0x0000_0400;
pub const DT_VCENTER: UINT = 0x0000_0004;
pub const DT_SINGLELINE: UINT = 0x0000_0020;
pub const DT_LEFT: UINT = 0x0000_0000;
pub const BK_TRANSPARENT: i32 = 1;
pub const DT_END_ELLIPSIS: UINT = 0x0000_8000;
pub const TRANSPARENT_BK: i32 = 1;
pub const LVM_SETIMAGELIST: UINT = LVM_FIRST + 3;
pub const LVSIL_SMALL: LPARAM = 1;
pub const LVM_SETBKCOLOR: UINT = LVM_FIRST + 1;
pub const LVM_SETTEXTCOLOR: UINT = LVM_FIRST + 36;
pub const LVM_SETTEXTBKCOLOR: UINT = LVM_FIRST + 38;
pub const RRF_RT_REG_DWORD: DWORD = 0x0000_0010;
pub const DWMWA_USE_IMMERSIVE_DARK_MODE: DWORD = 20;
pub const LVM_GETEXTENDEDLISTVIEWSTYLE: UINT = LVM_FIRST + 55;
pub const LVM_DELETEALLITEMS: UINT = LVM_FIRST + 9;
pub const LVM_GETNEXTITEM: UINT = LVM_FIRST + 12;
pub const LVM_GETSELECTEDCOUNT: UINT = LVM_FIRST + 50;
pub const LVM_SETITEMSTATE: UINT = LVM_FIRST + 43;
pub const LVM_GETITEMSTATE: UINT = LVM_FIRST + 44;
pub const LVM_GETITEMCOUNT: UINT = LVM_FIRST + 4;
pub const LVM_GETHEADER: UINT = LVM_FIRST + 31;
pub const LVM_ENSUREVISIBLE: UINT = LVM_FIRST + 19;
pub const LVM_SETCOLUMNWIDTH: UINT = LVM_FIRST + 30;
pub const LVM_GETSELECTIONMARK: UINT = LVM_FIRST + 66;
pub const LVM_SETSELECTIONMARK: UINT = LVM_FIRST + 67;
pub const LVS_REPORT: DWORD = 0x0001;
pub const LVS_SINGLESEL: DWORD = 0x0004;
pub const LVS_SHOWSELALWAYS: DWORD = 0x0008;
pub const LVS_NOSORTHEADER: DWORD = 0x8000;
pub const LVS_EX_FULLROWSELECT: DWORD = 0x0000_0020;
pub const LVS_EX_HEADERDRAGDROP: DWORD = 0x0000_0010;
pub const LVS_EX_DOUBLEBUFFER: DWORD = 0x0001_0000;
pub const LVCF_FMT: UINT = 0x0001;
pub const LVCF_WIDTH: UINT = 0x0002;
pub const LVCF_TEXT: UINT = 0x0004;
pub const LVCF_SUBITEM: UINT = 0x0008;
pub const LVCFMT_LEFT: i32 = 0x0000;
pub const LVCFMT_RIGHT: i32 = 0x0001;
pub const LVIF_IMAGE: UINT = 0x0002;
pub const LVIF_TEXT: UINT = 0x0001;
pub const LVIF_PARAM: UINT = 0x0004;
pub const LVIF_STATE: UINT = 0x0008;
pub const LVIS_SELECTED: UINT = 0x0002;
pub const LVIS_FOCUSED: UINT = 0x0001;
pub const LVNI_SELECTED: UINT = 0x0002;
pub const LVN_FIRST: UINT = 0xFFFF_FF9A; // -100 as u32
pub const LVN_ITEMCHANGED: UINT = LVN_FIRST - 1;
pub const LVN_COLUMNCLICK: UINT = LVN_FIRST - 8;
pub const LVN_GETDISPINFOW: UINT = LVN_FIRST - 77;
pub const LVN_KEYDOWN: UINT = LVN_FIRST - 55;
pub const NM_DBLCLK: UINT = LVN_FIRST - 3;
pub const NM_RETURN: UINT = LVN_FIRST - 4;
pub const NM_CLICK: UINT = LVN_FIRST - 2;
pub const LVHT_ONITEM: UINT = 0x0000_000E;
pub const VK_RETURN: usize = 0x0D;
pub const VK_TAB: usize = 0x09;
pub const VK_ESCAPE: usize = 0x1B;
pub const VK_DOWN: usize = 0x28;
pub const VK_UP: usize = 0x26;
pub const VK_F3: usize = 0x72;
pub const VK_F5: usize = 0x74;

// Status bar
pub const SB_SETTEXTW: UINT = 0x040B;
pub const SB_SETPARTS: UINT = 0x0404;
pub const SB_GETBORDERS: UINT = 0x0407;
pub const SB_SETMINHEIGHT: UINT = 0x0408;
pub const SBT_NOBORDERS: UINT = 0x0100;
pub const SBARS_SIZEGRIP: DWORD = 0x0100;

// Toolbar
pub const TB_BUTTONSTRUCTSIZE: UINT = 0x041E;
pub const TB_ADDBITMAP: UINT = 0x0413;
pub const TB_ADDBUTTONSW: UINT = 0x0444;
pub const TB_AUTOSIZE: UINT = 0x0421;
pub const TB_SETIMAGELIST: UINT = 0x0430;
pub const TB_BUTTONCOUNT: UINT = 0x0418;
pub const TB_ADDSTRINGW: UINT = 0x044D;
pub const TB_SETBUTTONSIZE: UINT = 0x041F;
pub const TB_SETPADDING: UINT = 0x0417;
pub const TBSTYLE_FLAT: DWORD = 0x0800;
pub const TBSTYLE_TOOLTIPS: DWORD = 0x0100;
pub const TBSTYLE_WRAPABLE: DWORD = 0x0200;
pub const BTNS_BUTTON: u8 = 0x00;
pub const BTNS_SEP: u8 = 0x01;
pub const BTNS_AUTOSIZE: u8 = 0x10;
pub const BTNS_SHOWTEXT: u8 = 0x40;
pub const TBSTATE_ENABLED: u8 = 0x04;
pub const TBSTATE_HIDDEN: u8 = 0x08;

// Progress bar
pub const PBM_SETRANGE32: UINT = 0x0406;
pub const PBM_SETPOS: UINT = 0x0402;
pub const PBM_SETSTATE: UINT = 0x0410;
pub const PBST_NORMAL: usize = 1;

// Combo box
pub const CB_ADDSTRING: UINT = 0x0143;
pub const CB_SETCURSEL: UINT = 0x014E;
pub const CB_GETCURSEL: UINT = 0x0147;
pub const CB_RESETCONTENT: UINT = 0x014B;

// Button
pub const BM_SETCHECK: UINT = 0x00F1;
pub const BM_GETCHECK: UINT = 0x00F0;
pub const BST_CHECKED: usize = 1;

// Edit
pub const EM_SETSEL: UINT = 0x00B1;
pub const EM_REPLACESEL: UINT = 0x00C2;
pub const EM_SETREADONLY: UINT = 0x00CF;

// Common dialog
pub const OFN_FILEMUSTEXIST: DWORD = 0x0000_1000;
pub const OFN_PATHMUSTEXIST: DWORD = 0x0000_0800;
pub const OFN_HIDEREADONLY: DWORD = 0x0000_0004;
pub const OFN_OVERWRITEPROMPT: DWORD = 0x0000_0002;
pub const BIF_RETURNONLYFSDIRS: UINT = 0x0001;
pub const BIF_NEWDIALOGSTYLE: UINT = 0x0040;
pub const BIF_EDITBOX: UINT = 0x0010;
pub const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;

// ------------------------------------------------------------------ functions

#[link(name = "kernel32")]
extern "system" {
    pub fn LoadLibraryExW(path: *const WCHAR, file: HANDLE, flags: DWORD) -> HMODULE;
    pub fn GetProcAddress(module: HMODULE, name: PCSTR) -> *mut std::ffi::c_void;
}
#[link(name = "kernel32")]
extern "system" {
    pub fn GetModuleHandleW(name: *const WCHAR) -> HINSTANCE;
    pub fn MulDiv(a: i32, b: i32, c: i32) -> i32;
    pub fn GetTickCount64() -> u64;
    pub fn GetLastError() -> u32;
}

#[link(name = "user32")]
extern "system" {
    pub fn RegisterClassExW(wc: *const WNDCLASSEXW) -> ATOM;
    pub fn CreateWindowExW(
        ex_style: DWORD,
        class: *const WCHAR,
        name: *const WCHAR,
        style: DWORD,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: HWND,
        menu: HMENU,
        inst: HINSTANCE,
        param: *mut c_void,
    ) -> HWND;
    pub fn DefWindowProcW(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT;
    pub fn GetMessageW(msg: *mut MSG, hwnd: HWND, min: UINT, max: UINT) -> BOOL;
    pub fn TranslateMessage(msg: *const MSG) -> BOOL;
    pub fn DispatchMessageW(msg: *const MSG) -> LRESULT;
    pub fn TranslateAcceleratorW(hwnd: HWND, accel: HACCEL, msg: *const MSG) -> i32;
    pub fn PostMessageW(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> BOOL;
    pub fn PostQuitMessage(code: i32);
    pub fn SendMessageW(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT;
    pub fn SetWindowTextW(hwnd: HWND, text: *const WCHAR) -> BOOL;
    pub fn GetWindowTextW(hwnd: HWND, text: *mut WCHAR, max: i32) -> i32;
    pub fn GetWindow(hwnd: HWND, cmd: UINT) -> HWND;
    pub fn GetDlgCtrlID(hwnd: HWND) -> i32;
    pub fn GetWindowTextLengthW(hwnd: HWND) -> i32;
    pub fn ShowWindow(hwnd: HWND, cmd: i32) -> BOOL;
    pub fn UpdateWindow(hwnd: HWND) -> BOOL;
    pub fn DestroyWindow(hwnd: HWND) -> BOOL;
    pub fn EnableWindow(hwnd: HWND, enable: BOOL) -> BOOL;
    pub fn IsWindowEnabled(hwnd: HWND) -> BOOL;
    pub fn SetFocus(hwnd: HWND) -> HWND;
    pub fn GetFocus() -> HWND;
    pub fn MessageBoxW(hwnd: HWND, text: *const WCHAR, caption: *const WCHAR, flags: UINT) -> i32;
    pub fn CreateMenu() -> HMENU;
    pub fn CreatePopupMenu() -> HMENU;
    pub fn AppendMenuW(menu: HMENU, flags: UINT, id: usize, text: *const WCHAR) -> BOOL;
    pub fn SetMenu(hwnd: HWND, menu: HMENU) -> BOOL;
    pub fn GetSystemMenu(hwnd: HWND, revert: BOOL) -> HMENU;
    pub fn CreateAcceleratorTableW(accel: *const ACCEL, count: i32) -> HACCEL;
    pub fn DestroyAcceleratorTable(accel: HACCEL) -> BOOL;
    pub fn LoadCursorW(inst: HINSTANCE, name: *const WCHAR) -> HCURSOR;
    pub fn GetStockObject(obj: i32) -> HGDIOBJ;
    pub fn SystemParametersInfoW(action: UINT, param: UINT, pv: *mut c_void, winini: UINT) -> BOOL;
    pub fn GetDpiForWindow(hwnd: HWND) -> UINT;
    pub fn GetDpiForSystem() -> UINT;
    pub fn SetProcessDpiAwarenessContext(ctx: isize) -> BOOL;
    pub fn GetSysColor(index: i32) -> DWORD;
    pub fn GetSysColorBrush(index: i32) -> HBRUSH;
    pub fn DrawFocusRect(hdc: HDC, rect: *const RECT) -> BOOL;
    pub fn BeginPaint(hwnd: HWND, ps: *mut PAINTSTRUCT) -> HDC;
    pub fn EndPaint(hwnd: HWND, ps: *const PAINTSTRUCT) -> BOOL;
    pub fn DrawTextW(hdc: HDC, text: *const WCHAR, len: i32, rect: *mut RECT, flags: UINT) -> i32;
    pub fn SetBkMode(hdc: HDC, mode: i32) -> i32;
    pub fn GetDlgItem(hwnd: HWND, id: i32) -> HWND;
    pub fn OffsetRect(rect: *mut RECT, dx: i32, dy: i32) -> BOOL;
    pub fn SelectObject(hdc: HDC, obj: HGDIOBJ) -> HGDIOBJ;
    pub fn SetWindowLongPtrW(hwnd: HWND, index: i32, value: isize) -> isize;
    pub fn GetWindowLongPtrW(hwnd: HWND, index: i32) -> isize;
    pub fn GetClientRect(hwnd: HWND, rect: *mut RECT) -> BOOL;
    pub fn AdjustWindowRectEx(rect: *mut RECT, style: DWORD, menu: BOOL, ex_style: DWORD) -> BOOL;
    pub fn GetWindowRect(hwnd: HWND, rect: *mut RECT) -> BOOL;
    pub fn MoveWindow(hwnd: HWND, x: i32, y: i32, w: i32, h: i32, repaint: BOOL) -> BOOL;
    pub fn InvalidateRect(hwnd: HWND, rect: *const RECT, erase: BOOL) -> BOOL;
    pub fn SetForegroundWindow(hwnd: HWND) -> BOOL;
    pub fn IsDialogMessageW(hwnd: HWND, msg: *const MSG) -> BOOL;
    pub fn ScreenToClient(hwnd: HWND, pt: *mut POINT) -> BOOL;
    pub fn GetCursorPos(pt: *mut POINT) -> BOOL;
    pub fn SetCapture(hwnd: HWND) -> HWND;
    pub fn ReleaseCapture() -> BOOL;
    pub fn TrackPopupMenu(
        menu: HMENU,
        flags: UINT,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: HWND,
        rect: *const RECT,
    ) -> BOOL;
    pub fn DestroyMenu(menu: HMENU) -> BOOL;
    pub fn CheckMenuItem(menu: HMENU, id: UINT, check: UINT) -> DWORD;
    pub fn EnableMenuItem(menu: HMENU, id: UINT, enable: UINT) -> i32;
    pub fn PrintWindow(hwnd: HWND, hdc: HDC, flags: UINT) -> BOOL;
    pub fn GetDC(hwnd: HWND) -> HDC;
    pub fn GetWindowDC(hwnd: HWND) -> HDC;
    pub fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
    pub fn SetWindowPos(
        hwnd: HWND,
        after: HWND,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: UINT,
    ) -> BOOL;
    pub fn SetActiveWindow(hwnd: HWND) -> HWND;
    pub fn BringWindowToTop(hwnd: HWND) -> BOOL;
    pub fn GetParent(hwnd: HWND) -> HWND;
}

#[link(name = "comctl32")]
extern "system" {
    pub fn InitCommonControlsEx(icc: *const INITCOMMONCONTROLSEX) -> BOOL;
    pub fn ImageList_Create(cx: i32, cy: i32, flags: UINT, initial: i32, grow: i32) -> HIMAGELIST;
    pub fn ImageList_Add(himl: HIMAGELIST, bitmap: HBITMAP, mask: HBITMAP) -> i32;
    pub fn ImageList_Destroy(himl: HIMAGELIST) -> BOOL;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn CreateFontIndirectW(lf: *const LOGFONTW) -> HFONT;
    pub fn DeleteObject(obj: HGDIOBJ) -> BOOL;
    pub fn CreateBitmap(
        w: i32,
        h: i32,
        planes: UINT,
        bits_per_pixel: UINT,
        data: *const c_void,
    ) -> HBITMAP;
    pub fn CreateCompatibleDC(hdc: HDC) -> HDC;
    pub fn CreateDIBSection(
        hdc: HDC,
        info: *const BITMAPINFO,
        usage: UINT,
        bits: *mut *mut c_void,
        section: *mut c_void,
        offset: DWORD,
    ) -> HBITMAP;
    pub fn CreateCompatibleBitmap(hdc: HDC, w: i32, h: i32) -> HBITMAP;
    pub fn DeleteDC(hdc: HDC) -> BOOL;
    pub fn BitBlt(
        dst: HDC,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        src: HDC,
        sx: i32,
        sy: i32,
        rop: DWORD,
    ) -> BOOL;
    pub fn GetDIBits(
        hdc: HDC,
        bitmap: HBITMAP,
        start: UINT,
        lines: UINT,
        bits: *mut c_void,
        info: *mut c_void,
        usage: UINT,
    ) -> i32;
    pub fn CreateSolidBrush(color: DWORD) -> HBRUSH;
    pub fn SetTextColor(hdc: HDC, color: DWORD) -> DWORD;
    pub fn SetBkColor(hdc: HDC, color: DWORD) -> DWORD;
    pub fn FillRect(hdc: HDC, rect: *const RECT, brush: HBRUSH) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    pub fn DragAcceptFiles(hwnd: HWND, accept: BOOL);
    pub fn DragQueryFileW(drop: *mut c_void, index: UINT, file: *mut WCHAR, max: UINT) -> UINT;
    pub fn DragFinish(drop: *mut c_void);
    pub fn SHBrowseForFolderW(bi: *const BROWSEINFOW) -> *mut c_void;
    pub fn SHGetPathFromIDListW(pidl: *const c_void, path: *mut WCHAR) -> BOOL;
    pub fn CommandLineToArgvW(cmd: *const WCHAR, argc: *mut i32) -> *mut *mut WCHAR;
}

#[link(name = "comdlg32")]
extern "system" {
    pub fn GetOpenFileNameW(ofn: *mut OPENFILENAMEW) -> BOOL;
    pub fn GetSaveFileNameW(ofn: *mut OPENFILENAMEW) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn RegCreateKeyExW(
        key: HKEY,
        sub: *const WCHAR,
        reserved: DWORD,
        class: *const WCHAR,
        options: DWORD,
        sam: DWORD,
        security: *mut c_void,
        out: *mut HKEY,
        disposition: *mut DWORD,
    ) -> i32;
    pub fn RegSetValueExW(
        key: HKEY,
        name: *const WCHAR,
        reserved: DWORD,
        kind: DWORD,
        data: *const u8,
        bytes: DWORD,
    ) -> i32;
    pub fn RegDeleteTreeW(key: HKEY, sub: *const WCHAR) -> i32;
    pub fn RegCloseKey(key: HKEY) -> i32;
    pub fn RegQueryValueExW(
        key: HKEY,
        name: *const WCHAR,
        reserved: *mut DWORD,
        kind: *mut DWORD,
        data: *mut u8,
        bytes: *mut DWORD,
    ) -> i32;
    pub fn RegGetValueW(
        key: HKEY,
        sub: *const WCHAR,
        name: *const WCHAR,
        flags: DWORD,
        kind: *mut DWORD,
        data: *mut std::ffi::c_void,
        bytes: *mut DWORD,
    ) -> i32;
    pub fn RegOpenKeyExW(
        key: HKEY,
        sub: *const WCHAR,
        options: DWORD,
        sam: DWORD,
        out: *mut HKEY,
    ) -> i32;
}

#[link(name = "dwmapi")]
extern "system" {
    pub fn DwmSetWindowAttribute(
        hwnd: HWND,
        attribute: DWORD,
        value: *const std::ffi::c_void,
        bytes: DWORD,
    ) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    pub fn CoTaskMemFree(p: *mut c_void);
}

// Opt a control out of visual styles. Two empty strings is the documented way to
// make a classically drawn control out of a themed one: a `BS_GROUPBOX` otherwise
// paints its own white interior, which is not the one OS grey this program uses.
#[link(name = "user32")]
extern "system" {
    pub fn CallWindowProcW(prev: isize, hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT;
}

#[link(name = "uxtheme")]
extern "system" {
    pub fn SetWindowTheme(hwnd: HWND, sub_app: LPCWSTR, sub_id: LPCWSTR) -> HRESULT;
}

#[repr(C)]
/// The button a `WM_DRAWITEM` asks about, with the device context to draw into.
#[repr(C)]
pub struct DRAWITEMSTRUCT {
    pub CtlType: UINT,
    pub CtlID: UINT,
    pub itemID: UINT,
    pub itemAction: UINT,
    pub itemState: UINT,
    pub hwndItem: HWND,
    pub hDC: HDC,
    pub rcItem: RECT,
    pub itemData: usize,
}

pub struct NMHDR {
    pub hwndFrom: HWND,
    pub idFrom: usize,
    pub code: UINT,
}

#[repr(C)]
pub struct NMLISTVIEW {
    pub hdr: NMHDR,
    pub iItem: i32,
    pub iSubItem: i32,
    pub uNewState: UINT,
    pub uOldState: UINT,
    pub uChanged: UINT,
    pub ptAction: POINT,
    pub lParam: LPARAM,
}

#[repr(C)]
pub struct NMLVKEYDOWN {
    pub hdr: NMHDR,
    pub wVKey: u16,
    pub flags: UINT,
}

// ------------------------------------------------------------------ text

/// A Rust string as the UTF-16 the API takes.
pub fn wide(s: &str) -> Vec<WCHAR> {
    let mut v: Vec<WCHAR> = s.encode_utf16().collect();
    v.push(0);
    v
}

/// The UTF-16 a fixed buffer holds.
pub fn from_wide(buf: &[WCHAR]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Read a window's text.
pub fn window_text(hwnd: HWND) -> String {
    // SAFETY: the length is asked first, then the buffer is that long plus the
    // terminator; the API writes at most what it was given.
    unsafe {
        let n = GetWindowTextLengthW(hwnd);
        if n <= 0 {
            return String::new();
        }
        let mut buf = vec![0 as WCHAR; n as usize + 1];
        let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if got <= 0 {
            return String::new();
        }
        from_wide(&buf[..got as usize])
    }
}

pub fn set_window_text(hwnd: HWND, text: &str) {
    let w = wide(text);
    // SAFETY: `w` is a NUL-terminated UTF-16 buffer that outlives the call.
    unsafe {
        SetWindowTextW(hwnd, w.as_ptr());
    }
}

// ==================================================================== painting
//
// What the window's own chrome needs: the messages a frameless window receives,
// the alpha blend that tints an icon, the mouse tracking that ends a hover, and
// the one timer the program owns.

pub const WM_ACTIVATE: UINT = 0x0006;
pub const WM_KILLFOCUS: UINT = 0x0008;
pub const WM_GETMINMAXINFO: UINT = 0x0024;
pub const WM_SETCURSOR: UINT = 0x0020;
pub const WM_NCCALCSIZE: UINT = 0x0083;
pub const WM_NCHITTEST: UINT = 0x0084;
pub const WM_NCPAINT: UINT = 0x0085;
pub const WM_NCACTIVATE: UINT = 0x0086;
pub const WM_GETDLGCODE: UINT = 0x0087;
pub const WM_KEYUP_CONST: UINT = 0x0101;
pub const WM_SYSKEYDOWN: UINT = 0x0104;
pub const WM_TIMER: UINT = 0x0113;
pub const WM_MOUSEMOVE: UINT = 0x0200;
pub const WM_LBUTTONDOWN: UINT = 0x0201;
pub const WM_LBUTTONUP: UINT = 0x0202;
pub const WM_LBUTTONDBLCLK: UINT = 0x0203;
pub const WM_RBUTTONDOWN: UINT = 0x0204;
pub const WM_MOUSEWHEEL: UINT = 0x020A;
pub const WM_CAPTURECHANGED: UINT = 0x0215;
pub const WM_MOUSELEAVE: UINT = 0x02A3;
pub const WM_DWMCOMPOSITIONCHANGED: UINT = 0x031E;

pub const WS_THICKFRAME: DWORD = 0x0004_0000;
pub const WS_MINIMIZEBOX: DWORD = 0x0002_0000;
pub const WS_MAXIMIZEBOX: DWORD = 0x0001_0000;
pub const WS_EX_TOOLWINDOW: DWORD = 0x0000_0080;

pub const HTNOWHERE: LRESULT = 0;
pub const HTCLIENT: LRESULT = 1;
pub const HTCAPTION: LRESULT = 2;
pub const HTMINBUTTON: LRESULT = 8;
pub const HTMAXBUTTON: LRESULT = 9;
pub const HTLEFT: LRESULT = 10;
pub const HTRIGHT: LRESULT = 11;
pub const HTTOP: LRESULT = 12;
pub const HTTOPLEFT: LRESULT = 13;
pub const HTTOPRIGHT: LRESULT = 14;
pub const HTBOTTOM: LRESULT = 15;
pub const HTBOTTOMLEFT: LRESULT = 16;
pub const HTBOTTOMRIGHT: LRESULT = 17;
pub const HTCLOSE: LRESULT = 20;

pub const SC_MINIMIZE: WPARAM = 0xF020;
pub const SC_MAXIMIZE: WPARAM = 0xF030;
pub const SC_RESTORE: WPARAM = 0xF120;
pub const SC_CLOSE: WPARAM = 0xF060;

pub const SW_MAXIMIZE: i32 = 3;
pub const SW_RESTORE: i32 = 9;

pub const IDC_ARROW_RESOURCE: usize = 32512;
pub const IDC_IBEAM_RESOURCE: usize = 32513;
pub const IDC_SIZENWSE_RESOURCE: usize = 32642;
pub const IDC_SIZENESW_RESOURCE: usize = 32643;
pub const IDC_SIZEWE_RESOURCE: usize = 32644;
pub const IDC_SIZENS_RESOURCE: usize = 32645;
pub const IDC_HAND_RESOURCE: usize = 32649;

/// `DwmSetWindowAttribute(hwnd, 33, ...)`: the corner preference of a window that
/// paints its own frame. Windows 10 has no such attribute and says so politely.
pub const DWMWA_WINDOW_CORNER_PREFERENCE: DWORD = 33;
pub const DWMWCP_ROUND: DWORD = 2;
pub const DWMWA_BORDER_COLOR: DWORD = 34;

pub const AC_SRC_OVER: u8 = 0x00;
pub const AC_SRC_ALPHA: u8 = 0x01;
pub const SRCCOPY: DWORD = 0x00CC_0020;
pub const TME_LEAVE: DWORD = 0x0000_0002;
pub const SPI_GETWORKAREA: UINT = 0x0030;

pub const VK_BACK: usize = 0x08;
pub const VK_SPACE: usize = 0x20;
pub const VK_PRIOR: usize = 0x21;
pub const VK_NEXT: usize = 0x22;
pub const VK_END: usize = 0x23;
pub const VK_HOME: usize = 0x24;
pub const VK_LEFT: usize = 0x25;
pub const VK_RIGHT: usize = 0x27;
pub const VK_SHIFT: i32 = 0x10;
pub const VK_CONTROL: i32 = 0x11;
pub const VK_MENU: i32 = 0x12;

pub const DT_RIGHT: UINT = 0x0000_0002;
pub const DT_BOTTOM: UINT = 0x0000_0008;
pub const DT_WORDBREAK: UINT = 0x0000_0010;
pub const DT_NOPREFIX: UINT = 0x0000_0800;
pub const DT_PATH_ELLIPSIS: UINT = 0x0000_4000;
pub const DT_EDITCONTROL: UINT = 0x0000_2000;
pub const DT_HIDEPREFIX: UINT = 0x0010_0000;

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct BLENDFUNCTION {
    pub BlendOp: u8,
    pub BlendFlags: u8,
    pub SourceConstantAlpha: u8,
    pub AlphaFormat: u8,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct TRACKMOUSEEVENT {
    pub cbSize: DWORD,
    pub dwFlags: DWORD,
    pub hwndTrack: HWND,
    pub dwHoverTime: DWORD,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct MINMAXINFO {
    pub ptReserved: POINT,
    pub ptMaxSize: POINT,
    pub ptMaxPosition: POINT,
    pub ptMinTrackSize: POINT,
    pub ptMaxTrackSize: POINT,
}

#[link(name = "msimg32")]
extern "system" {
    /// The one call that puts a tinted, antialiased icon on a surface: the asset
    /// is premultiplied BGRA, which is exactly what `AC_SRC_ALPHA` wants.
    pub fn AlphaBlend(
        dst: HDC,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        src: HDC,
        sx: i32,
        sy: i32,
        sw: i32,
        sh: i32,
        blend: BLENDFUNCTION,
    ) -> BOOL;
}

#[link(name = "user32")]
extern "system" {
    pub fn SetTimer(hwnd: HWND, id: usize, ms: UINT, proc_: *mut c_void) -> usize;
    pub fn KillTimer(hwnd: HWND, id: usize) -> BOOL;
    pub fn TrackMouseEvent(tme: *mut TRACKMOUSEEVENT) -> BOOL;
    pub fn SetCursor(cursor: HCURSOR) -> HCURSOR;
    pub fn GetKeyState(vk: i32) -> i16;
    pub fn IsZoomed(hwnd: HWND) -> BOOL;
    pub fn IsWindowVisible(hwnd: HWND) -> BOOL;
    pub fn ClientToScreen(hwnd: HWND, pt: *mut POINT) -> BOOL;
    pub fn GetClassNameW(hwnd: HWND, name: *mut WCHAR, max: i32) -> i32;
    pub fn GetUpdateRect(hwnd: HWND, rect: *mut RECT, erase: BOOL) -> BOOL;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn SaveDC(hdc: HDC) -> i32;
    pub fn RestoreDC(hdc: HDC, saved: i32) -> BOOL;
    pub fn IntersectClipRect(hdc: HDC, l: i32, t: i32, r: i32, b: i32) -> i32;
    pub fn GetTextExtentPoint32W(hdc: HDC, s: *const WCHAR, n: i32, size: *mut POINT) -> BOOL;
}

/// A `RECT` from four edges, which reads better than a struct literal in the
/// painting code.
pub const fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
    RECT {
        left,
        top,
        right,
        bottom,
    }
}

pub fn rect_w(r: &RECT) -> i32 {
    r.right - r.left
}

pub fn rect_h(r: &RECT) -> i32 {
    r.bottom - r.top
}

/// Whether a point is inside a rect: half open, like every rectangle here.
pub fn hit(r: &RECT, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

// ---------------------------------------------------------------- frame

pub const WM_NCMOUSEMOVE: UINT = 0x00A0;
pub const WM_NCLBUTTONDBLCLK: UINT = 0x00A3;
pub const WA_INACTIVE: usize = 0;
pub const MONITOR_DEFAULTTONEAREST: DWORD = 2;

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct MONITORINFO {
    pub cbSize: DWORD,
    pub rcMonitor: RECT,
    pub rcWork: RECT,
    pub dwFlags: DWORD,
}

#[link(name = "user32")]
extern "system" {
    pub fn MonitorFromWindow(hwnd: HWND, flags: DWORD) -> *mut c_void;
    pub fn GetMonitorInfoW(monitor: *mut c_void, info: *mut MONITORINFO) -> BOOL;
}

pub const CS_DBLCLKS: UINT = 0x0008;
pub const SWP_NOSIZE: UINT = 0x0001;
pub const SWP_NOMOVE: UINT = 0x0002;

// ------------------------------------------------------------------ accelerators

/// Build an accelerator table from a slice of entries.
///
/// # Why this is not one call
/// An `ACCEL` is six bytes, so a `[ACCEL; N]` static is only two byte aligned -
/// and `CreateAcceleratorTableW` reads the table a DWORD at a time, which fails
/// with `ERROR_NOACCESS` when the array happens to land on a two-mod-four
/// address. The entries are copied into a `Vec<u32>` here, whose buffer is
/// guaranteed four byte aligned, and Windows copies them before this returns.
pub fn create_accels(entries: &[ACCEL]) -> HACCEL {
    let bytes = std::mem::size_of_val(entries);
    let mut raw: Vec<u32> = vec![0; bytes.div_ceil(4)];
    let base = raw.as_mut_ptr() as *mut u8;
    // The entries are copied as they sit in memory: `ACCEL` is `repr(C)`, so its
    // six bytes are already the layout Windows reads (a pad byte after `fVirt`).
    // SAFETY: the source is `entries.len() * size_of::<ACCEL>()` bytes and the
    // destination is that many rounded up to whole DWORDs.
    unsafe {
        std::ptr::copy_nonoverlapping(entries.as_ptr() as *const u8, base, bytes);
    }
    // SAFETY: the buffer is a whole number of entries, four byte aligned, and
    // outlives the call.
    let table = unsafe { CreateAcceleratorTableW(base as *const ACCEL, entries.len() as i32) };
    drop(raw);
    table
}

#[cfg(test)]
mod accel_tests {
    use super::*;

    #[test]
    fn a_table_of_nine_entries_is_built_and_released() {
        let entries = [
            ACCEL {
                fVirt: FCONTROL | FVIRTKEY,
                key: b'O' as u16,
                cmd: 200,
            },
            ACCEL {
                fVirt: FCONTROL | FVIRTKEY,
                key: b'N' as u16,
                cmd: 210,
            },
            ACCEL {
                fVirt: FCONTROL | FVIRTKEY,
                key: b'E' as u16,
                cmd: 211,
            },
            ACCEL {
                fVirt: FCONTROL | FVIRTKEY,
                key: b'H' as u16,
                cmd: 212,
            },
            ACCEL {
                fVirt: FCONTROL | FVIRTKEY,
                key: b'T' as u16,
                cmd: 214,
            },
            ACCEL {
                fVirt: FCONTROL | FVIRTKEY,
                key: b'I' as u16,
                cmd: 216,
            },
            ACCEL {
                fVirt: FCONTROL | FVIRTKEY,
                key: b'F' as u16,
                cmd: 218,
            },
            ACCEL {
                fVirt: FVIRTKEY,
                key: VK_F3 as u16,
                cmd: 218,
            },
            ACCEL {
                fVirt: FVIRTKEY,
                key: VK_F5 as u16,
                cmd: 216,
            },
        ];
        let table = create_accels(&entries);
        assert!(
            !table.is_null(),
            "the table is the one thing the keyboard has"
        );
        // SAFETY: the table was created just above and is released once.
        unsafe {
            DestroyAcceleratorTable(table);
        }
    }

    #[test]
    fn an_accel_is_the_six_bytes_windows_expects() {
        assert_eq!(std::mem::size_of::<ACCEL>(), 6);
    }
}

pub const BST_UNCHECKED: usize = 0;
pub const DLGC_BUTTON: LRESULT = 0x0000_2000;
