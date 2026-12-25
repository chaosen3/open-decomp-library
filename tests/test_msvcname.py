"""MSVC name decoder (`odl.msvcname`). Every name here is invented; none comes from a real program."""
from __future__ import annotations

import sys
import time
import tracemalloc
import unittest

from odl import facts, importers, msvcname

# (mangled, name as undname prints it with "name only", kind, special)
CASES = [
    ('?f@@YAXP8Crow@bird@@EAAXH@Z@Z', 'f', 'function', ''),
    ('??$f@P8Crow@bird@@EAAXH@Z@@YAXXZ', 'f<void (__cdecl bird::Crow::*)(int) __ptr64>', 'function', ''),
    ('??$f@P8Crow@bird@@EBAHXZ@@YAXXZ', 'f<int (__cdecl bird::Crow::*)(void)const __ptr64>', 'function', ''),
    ('??$f@Q8Crow@bird@@EBAHXZ@@YAXXZ', 'f<int (__cdecl bird::Crow::*const)(void)const __ptr64>', 'function', ''),
    ('??$f@Q6AXXZ@@YAXXZ', 'f<void (__cdecl*const)(void)>', 'function', ''),
    ('??$f@PEQCrow@bird@@H@@YAXXZ', 'f<int bird::Crow::* __ptr64>', 'function', ''),
    ('??$f@PERCrow@bird@@H@@YAXXZ', 'f<int const bird::Crow::* __ptr64>', 'function', ''),
    ('??$f@$$BY02H@@YAXXZ', 'f<int [3]>', 'function', ''),
    ('??$f@$$BY123H@@YAXXZ', 'f<int [3][4]>', 'function', ''),
    ('??$f@AEAY02H@@YAXXZ', 'f<int (& __ptr64)[3]>', 'function', ''),
    ('??$f@AEBY02H@@YAXXZ', 'f<int (const & __ptr64)[3]>', 'function', ''),
    ('??$f@AEAY02$$CBH@@YAXXZ', 'f<int const (& __ptr64)[3]>', 'function', ''),
    ('??$f@PEAY123PEAD@@YAXXZ', 'f<char * __ptr64 (* __ptr64)[3][4]>', 'function', ''),
    ('??$f@$$BY02$$CBD@@YAXXZ', 'f<char const [3]>', 'function', ''),
    ('??$f@$$T@@YAXXZ', 'f<std::nullptr_t>', 'function', ''),
    ('??$f@$$CBH@@YAXXZ', 'f<int const >', 'function', ''),
    ('??$f@$$CAH@@YAXXZ', 'f<int>', 'function', ''),
    ('??$f@$$CDH@@YAXXZ', 'f<int const volatile >', 'function', ''),
    ('??$f@$$CBPEAH@@YAXXZ', 'f<int * __ptr64 const >', 'function', ''),
    ('??$f@$$CBQEAH@@YAXXZ', 'f<int * __ptr64 const >', 'function', ''),
    ('??$f@SEAH@@YAXXZ', 'f<int * __ptr64 const volatile>', 'function', ''),
    ('??$f@REAH@@YAXXZ', 'f<int * __ptr64 volatile>', 'function', ''),
    ('??$f@PECH@@YAXXZ', 'f<int volatile * __ptr64>', 'function', ''),
    ('??$f@PEDH@@YAXXZ', 'f<int const volatile * __ptr64>', 'function', ''),
    ('??$f@PEIAH@@YAXXZ', 'f<int * __ptr64 __restrict>', 'function', ''),
    ('??$f@PEFAH@@YAXXZ', 'f<int __unaligned * __ptr64>', 'function', ''),
    ('??$f@$$QEAH@@YAXXZ', 'f<int && __ptr64>', 'function', ''),
    ('??$f@$$QEBVCrow@@@@YAXXZ', 'f<Crow const && __ptr64>', 'function', ''),
    ('??$f@$$RECH@@YAXXZ', 'f<int volatile && __ptr64 volatile>', 'function', ''),
    ('??$f@BECH@@YAXXZ', 'f<int volatile & __ptr64 volatile>', 'function', ''),
    ('??$f@$$A6AXH@Z@@YAXXZ', 'f<void __cdecl(int)>', 'function', ''),
    ('??$f@$$A6AXHZZ@@YAXXZ', 'f<void __cdecl(int,...)>', 'function', ''),
    ('??$f@$$A6AXZZ@@YAXXZ', 'f<void __cdecl(...)>', 'function', ''),
    ('??$f@$$A8@@EBAXH@Z@@YAXXZ', 'f<void __cdecl(int)const __ptr64>', 'function', ''),
    ('??$f@$$A6AXH@_E@@YAXXZ', 'f<void __cdecl(int) noexcept>', 'function', ''),
    ('??$f@P6AXH@_E@@YAXXZ', 'f<void (__cdecl*)(int) noexcept>', 'function', ''),
    ('??$f@P6AP6AHXZXZ@@YAXXZ', 'f<int (__cdecl*(__cdecl*)(void))(void)>', 'function', ''),
    ('??$f@P6APEAY02HXZ@@YAXXZ', 'f<int (* __ptr64 (__cdecl*)(void))[3]>', 'function', ''),
    ('??$f@PEAP6AXXZ@@YAXXZ', 'f<void (__cdecl** __ptr64)(void)>', 'function', ''),
    ('??$f@PEAPEAP6AXXZ@@YAXXZ', 'f<void (__cdecl** __ptr64 * __ptr64)(void)>', 'function', ''),
    ('??$f@PEBP6AXXZ@@YAXXZ', 'f<void (__cdecl*const * __ptr64)(void)>', 'function', ''),
    ('??$f@$$CBP6AXXZ@@YAXXZ', 'f<void (__cdecl*const )(void)>', 'function', ''),
    ('??$f@QEBQEBD@@YAXXZ', 'f<char const * __ptr64 const * __ptr64 const>', 'function', ''),
    ('??$f@PEBPEBD@@YAXXZ', 'f<char const * __ptr64 const * __ptr64>', 'function', ''),
    ('??$f@PEBQEBD@@YAXXZ', 'f<char const * __ptr64 const * __ptr64>', 'function', ''),
    ('??$f@PEAQEBD@@YAXXZ', 'f<char const * __ptr64 * __ptr64>', 'function', ''),
    ('??$f@AEBPEBD@@YAXXZ', 'f<char const * __ptr64 const & __ptr64>', 'function', ''),
    ('??$f@PEBREBD@@YAXXZ', 'f<char const * __ptr64 const * __ptr64>', 'function', ''),
    ('??$f@PECQEBD@@YAXXZ', 'f<char const * __ptr64 volatile * __ptr64>', 'function', ''),
    ('??$f@PEDQEBD@@YAXXZ', 'f<char const * __ptr64 const volatile * __ptr64>', 'function', ''),
    ('??$f@AEBQ8Crow@@EAAXXZ@@YAXXZ', 'f<void (__cdecl Crow::*const & __ptr64)(void) __ptr64>', 'function', ''),
    ('??$f@AEAP8Crow@@EAAXXZ@@YAXXZ', 'f<void (__cdecl Crow::*& __ptr64)(void) __ptr64>', 'function', ''),
    ('??$f@$1?go@@YAXXZ@@YAXXZ', 'f<&go>', 'function', ''),
    ('??$f@$1?go@Crow@@QEAAXXZ@@YAXXZ', 'f<&Crow::go>', 'function', ''),
    ('??$f@$1?count@Crow@@2HA@@YAXXZ', 'f<&Crow::count>', 'function', ''),
    ('??$f@$E?count@Crow@@2HA@@YAXXZ', 'f<Crow::count>', 'function', ''),
    ('??$f@$1@@@YAXXZ', 'f<NULL>', 'function', ''),
    ('??$f@$H?go@Crow@@QEAAXXZA@@@YAXXZ', 'f<{Crow::go,0}>', 'function', ''),
    ('??$f@$H?go@Crow@@QEAAXXZ7@@YAXXZ', 'f<{Crow::go,8}>', 'function', ''),
    ('??$f@$F3A@@@YAXXZ', 'f<{4,0}>', 'function', ''),
    ('??$f@$0A@@@YAXXZ', 'f<0>', 'function', ''),
    ('??$f@$00@@YAXXZ', 'f<1>', 'function', ''),
    ('??$f@$0?0@@YAXXZ', 'f<-1>', 'function', ''),
    ('??$f@$0?A@@@YAXXZ', 'f<-0>', 'function', ''),
    ('??$f@$0PPPPPPPPPPPPPPPP@@@YAXXZ', 'f<18446744073709551615>', 'function', ''),
    ('??$f@$0IAAAAAAAAAAAAAAA@@@YAXXZ', 'f<9223372036854775808>', 'function', ''),
    ('??$f@$0?IAAAAAAAAAAAAAAA@@@YAXXZ', 'f<-9223372036854775808>', 'function', ''),
    ('??$f@$0?PPPPPPPPPPPPPPPP@@@YAXXZ', 'f<-18446744073709551615>', 'function', ''),
    ('??$f@$$V@@YAXXZ', 'f<>', 'function', ''),
    ('??$f@H$$V@@YAXXZ', 'f<int>', 'function', ''),
    ('??$f@$$$V@@YAXXZ', 'f<>', 'function', ''),
    ('??$f@H$$ZM@@YAXXZ', 'f<int,float>', 'function', ''),
    ('??$f@H$S@@YAXXZ', 'f<int>', 'function', ''),
    ('??$f@$$YHandle@bird@@@@YAXXZ', 'f<bird::Handle>', 'function', ''),
    ('??$f@Vbox@@@@YAXXZ', 'f<box>', 'function', ''),
    ('??$f@TUni@@@@YAXXZ', 'f<Uni>', 'function', ''),
    ('??$f@W4Mode@@@@YAXXZ', 'f<enum Mode>', 'function', ''),
    ('??$f@$$CBW4Mode@@@@YAXXZ', 'f<enum Mode const >', 'function', ''),
    ('??$f@PEAW4Mode@@@@YAXXZ', 'f<enum Mode * __ptr64>', 'function', ''),
    ('??$f@_N_J_K_W_S_U_Q@@YAXXZ', 'f<bool,__int64,unsigned __int64,wchar_t,char16_t,char32_t,char8_t>', 'function', ''),
    ('??$f@_D_E_F_G_H_I_L_M@@YAXXZ', 'f<__int8,unsigned __int8,__int16,unsigned __int16,__int32,unsigned __int32,__int128,unsigned __int128>', 'function', ''),
    ('??$f@CDEFGHIJKMNOX@@YAXXZ', 'f<signed char,char,unsigned char,short,unsigned short,int,unsigned int,long,unsigned long,float,double,long double,void>', 'function', ''),
    ('??$f@$MPEAH0A@@@YAXXZ', 'f<0>', 'function', ''),
    ('??$f@$MH00@@YAXXZ', 'f<1>', 'function', ''),
    ('??$?0H@Crow@@QEAA@H@Z', 'Crow::Crow<int>', 'function', 'constructor'),
    ('??$?BH@Crow@@QEBAHXZ', 'Crow::operator<int> int', 'function', 'conversion operator'),
    ('??$?BPEAH@Crow@@QEBAPEAHXZ', 'Crow::operator<int * __ptr64> int * __ptr64', 'function', 'conversion operator'),
    ('??$?6H@bird@@YAAEAVOut@0@AEAV10@H@Z', 'bird::operator<<<int>', 'function', 'operator'),
    ('??$?RH@Crow@@QEBAXH@Z', 'Crow::operator()<int>', 'function', 'operator'),
    ('??BCrow@@QEBA_NXZ', 'Crow::operator bool', 'function', 'conversion operator'),
    ('??BCrow@@QEBAPEBDXZ', 'Crow::operator char const * __ptr64', 'function', 'conversion operator'),
    ('??BCrow@@QEBAP6AXXZXZ', 'Crow::operator void (__cdecl*)(void)', 'function', 'conversion operator'),
    ('??BCrow@@QEBA?AW4Mode@@XZ', 'Crow::operator enum Mode', 'function', 'conversion operator'),
    ('??BCrow@@QEBAAEBVEgg@@XZ', 'Crow::operator Egg const & __ptr64', 'function', 'conversion operator'),
    ('??0?$Box@H@@QEAA@XZ', 'Box<int>::Box<int>', 'function', 'constructor'),
    ('??1?$Box@H@@QEAA@XZ', 'Box<int>::~Box<int>', 'function', 'destructor'),
    ('??5Crow@@QEAAAEAV0@H@Z', 'Crow::operator>>', 'function', 'operator'),
    ('??7Crow@@QEBA_NXZ', 'Crow::operator!', 'function', 'operator'),
    ('??JCrow@@QEAAPEAHXZ', 'Crow::operator->*', 'function', 'operator'),
    ('??LCrow@@QEAAHH@Z', 'Crow::operator%', 'function', 'operator'),
    ('??PCrow@@QEAAHH@Z', 'Crow::operator>=', 'function', 'operator'),
    ('??QCrow@@QEAAHH@Z', 'Crow::operator,', 'function', 'operator'),
    ('??SCrow@@QEAAHXZ', 'Crow::operator~', 'function', 'operator'),
    ('??TCrow@@QEAAHH@Z', 'Crow::operator^', 'function', 'operator'),
    ('??ICrow@@QEAAHH@Z', 'Crow::operator&', 'function', 'operator'),
    ('??GCrow@@QEAAHH@Z', 'Crow::operator-', 'function', 'operator'),
    ('??VCrow@@QEAAHH@Z', 'Crow::operator&&', 'function', 'operator'),
    ('??WCrow@@QEAAHH@Z', 'Crow::operator||', 'function', 'operator'),
    ('??XCrow@@QEAAHH@Z', 'Crow::operator*=', 'function', 'operator'),
    ('??ZCrow@@QEAAHH@Z', 'Crow::operator-=', 'function', 'operator'),
    ('??NCrow@@QEAAHH@Z', 'Crow::operator<=', 'function', 'operator'),
    ('??OCrow@@QEAAHH@Z', 'Crow::operator>', 'function', 'operator'),
    ('??_1Crow@@QEAAHH@Z', 'Crow::operator%=', 'function', 'operator'),
    ('??_2Crow@@QEAAHH@Z', 'Crow::operator>>=', 'function', 'operator'),
    ('??_4Crow@@QEAAHH@Z', 'Crow::operator&=', 'function', 'operator'),
    ('??_6Crow@@QEAAHH@Z', 'Crow::operator^=', 'function', 'operator'),
    ('??_ICrow@@YAXPEAX@Z', "Crow::`vector destructor iterator'", 'function', 'vector destructor iterator'),
    ('??_OCrow@@QEAAXXZ', "Crow::`copy constructor closure'", 'function', 'copy constructor closure'),
    ('??_TCrow@@QEAAXXZ', "Crow::`local vftable constructor closure'", 'function', 'local vftable constructor closure'),
    ('??_J@YAXPEAX@Z', "`vector vbase constructor iterator'", 'function', 'vector vbase constructor iterator'),
    ('??_N@YAXPEAX@Z', "`eh vector vbase constructor iterator'", 'function', 'eh vector vbase constructor iterator'),
    ('??_X@YAXPEAX@Z', "`placement delete closure'", 'function', 'placement delete closure'),
    ('??_Y@YAXPEAX@Z', "`placement delete[] closure'", 'function', 'placement delete[] closure'),
    ('??_KCrow@@6B@', "Crow::`virtual displacement map'", 'other', 'virtual displacement map'),
    ('??__LCrow@@QEAAXXZ', 'Crow::operator co_await', 'function', 'operator'),
    ('??__MCrow@@QEAAXXZ', 'Crow::operator<=>', 'function', 'operator'),
    ('??__K_deg@@YANN@Z', 'operator "" _deg', 'function', 'operator'),
    ('??__K_deg@bird@@YANN@Z', 'bird::operator "" _deg', 'function', 'operator'),
    ('??__EFoo@@YAXXZ', "`dynamic initializer for 'Foo''", 'function', 'dynamic initializer'),
    ('??__E?$S1@@3VCrow@@A@@YAXXZ', "`dynamic initializer for '$S1''", 'function', 'dynamic initializer'),
    ('??_7Crow@@6B@', "Crow::`vftable'", 'vftable', 'vftable'),
    ('??_7Crow@@6BEgg@bird@@@', "Crow::`vftable'", 'vftable', 'vftable'),
    ('??_7Crow@@6BEgg@@Nest@@@', "Crow::`vftable'", 'vftable', 'vftable'),
    ('??_7Crow@@6B0@@', "Crow::`vftable'", 'vftable', 'vftable'),
    ('??_8Crow@@7B@', "Crow::`vbtable'", 'vbtable', 'vbtable'),
    ('??_8Crow@@7BEgg@@@', "Crow::`vbtable'", 'vbtable', 'vbtable'),
    ('??_SCrow@@6B@', "Crow::`local vftable'", 'vftable', 'local vftable'),
    ('??_R0?AVCrow@bird@@@8', "bird::Crow `RTTI Type Descriptor'", 'rtti', 'RTTI Type Descriptor'),
    ('??_R0?AUCrow@@@8', "Crow `RTTI Type Descriptor'", 'rtti', 'RTTI Type Descriptor'),
    ('??_R0H@8', "int `RTTI Type Descriptor'", 'rtti', 'RTTI Type Descriptor'),
    ('??_R0PEAH@8', "int * __ptr64 `RTTI Type Descriptor'", 'rtti', 'RTTI Type Descriptor'),
    ('??_R0PEAX@8', "void * __ptr64 `RTTI Type Descriptor'", 'rtti', 'RTTI Type Descriptor'),
    ('??_R0?AW4Mode@@@8', "enum Mode `RTTI Type Descriptor'", 'rtti', 'RTTI Type Descriptor'),
    ('??_R0PEAVCrow@@@8', "Crow * __ptr64 `RTTI Type Descriptor'", 'rtti', 'RTTI Type Descriptor'),
    ('??_R1A@?0A@EA@Crow@bird@@8', "bird::Crow::`RTTI Base Class Descriptor at (0,-1,0,64)'", 'rtti', 'RTTI Base Class Descriptor'),
    ('??_R17?0A@EA@Crow@@8', "Crow::`RTTI Base Class Descriptor at (8,-1,0,64)'", 'rtti', 'RTTI Base Class Descriptor'),
    ('??_R2Crow@@8', "Crow::`RTTI Base Class Array'", 'rtti', 'RTTI Base Class Array'),
    ('??_R3Crow@@8', "Crow::`RTTI Class Hierarchy Descriptor'", 'rtti', 'RTTI Class Hierarchy Descriptor'),
    ('??_R4Crow@@6B@', "Crow::`RTTI Complete Object Locator'", 'rtti', 'RTTI Complete Object Locator'),
    ('??_R4Crow@@6BEgg@@@', "Crow::`RTTI Complete Object Locator'", 'rtti', 'RTTI Complete Object Locator'),
    ('??_C@_03ABCDEFGH@abc@', "`string'", 'string', 'string literal'),
    ('??_9Crow@@$BHI@AA', "Crow::`vcall'{120}'", 'thunk', 'vcall'),
    ('??_9Crow@@$BA@AA', "Crow::`vcall'{0}'", 'thunk', 'vcall'),
    ('??_ECrow@@$4PPPPPPPM@A@EAAPEAXI@Z', "Crow::`vector deleting destructor'", 'thunk', 'vector deleting destructor'),
    ('??_ECrow@@$R477PPPPPPPM@7EAAPEAXI@Z', "Crow::`vector deleting destructor'", 'thunk', 'vector deleting destructor'),
    ('??_ECrow@@W7EAAPEAXI@Z', "Crow::`vector deleting destructor'", 'thunk', 'vector deleting destructor'),
    ('?go@Crow@@W7EAAXXZ', 'Crow::go', 'thunk', ''),
    ('?go@Crow@@G7EAAXXZ', 'Crow::go', 'thunk', ''),
    ('?go@Crow@@$4PPPPPPPM@A@EAAXXZ', 'Crow::go', 'thunk', ''),
    ('?go@Crow@@$0PPPPPPPM@A@EAAXXZ', 'Crow::go', 'thunk', ''),
    ('?go@Crow@@$R4BA@7PPPPPPPM@A@EAAXXZ', 'Crow::go', 'thunk', ''),
    ('?go@Crow@@QEGAAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@QEHAAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@QEGBAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@QEAAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@QEAAXX_E', 'Crow::go', 'function', ''),
    ('?go@Crow@@QEIAAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@SAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@UEAAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@EEAAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@CAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@KAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@MEAAXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@QAEXXZ', 'Crow::go', 'function', ''),
    ('?go@Crow@@UBEHXZ', 'Crow::go', 'function', ''),
    ('?go@@YGXXZ', 'go', 'function', ''),
    ('?go@@YIXXZ', 'go', 'function', ''),
    ('?go@@YQXXZ', 'go', 'function', ''),
    ('?go@@9', 'go', 'other', ''),
    ('?go@bird@@9', 'bird::go', 'other', ''),
    ('?v@@3HA', 'v', 'data', ''),
    ('?v@@3HB', 'v', 'data', ''),
    ('?v@@3HC', 'v', 'data', ''),
    ('?v@@3PEAHEA', 'v', 'data', ''),
    ('?v@@3PEBHEB', 'v', 'data', ''),
    ('?v@@3QEBHEB', 'v', 'data', ''),
    ('?v@@3PEAPEAHEA', 'v', 'data', ''),
    ('?v@@3AEAHEA', 'v', 'data', ''),
    ('?v@@3PAY02HA', 'v', 'data', ''),
    ('?v@@3PEAY02HEA', 'v', 'data', ''),
    ('?v@@3QAY01HA', 'v', 'data', ''),
    ('?v@@3PAHA', 'v', 'data', ''),
    ('?v@@3P6AXXZEA', 'v', 'data', ''),
    ('?v@@3P8Crow@@EAAXXZEQ1@', 'v', 'data', ''),
    ('?v@@3PEQCrow@@HEQ1@', 'v', 'data', ''),
    ('?v@Crow@@2_NA', 'Crow::v', 'data', ''),
    ('?v@Crow@@0HA', 'Crow::v', 'data', ''),
    ('?v@Crow@@1HA', 'Crow::v', 'data', ''),
    ('?v@?1??go@@YAXXZ@4HA', "`go'::`2'::v", 'data', ''),
    ('?v@?1???0Crow@@QEAA@XZ@4HA', "`Crow::Crow'::`2'::v", 'data', ''),
    ('?v@?BA@??go@@YAXXZ@4HA', "`go'::`16'::v", 'data', ''),
    ('?v@?A@??go@@YAXXZ@4HA', "`go'::`anonymous namespace'::v", 'data', ''),
    ('?v@?1??go@@9@9', "`go'::`2'::v", 'data', ''),
    ('?v@?1??go@@9@4HA', "`go'::`2'::v", 'data', ''),
    ('?$TSS0@?1??go@@YAXXZ@4HA', "`go'::`2'::$TSS0", 'guard', 'local static thread guard'),
    ('?$S1@?1??go@@YAXXZ@4IA', "`go'::`2'::$S1", 'guard', 'local static guard'),
    ('??_B?1??go@@YAXXZ@51', "`go'::`2'::`local static guard'", 'guard', 'local static guard'),
    ('??__J?1??go@@YAXXZ@51', "`go'::`2'::`local static thread guard'", 'guard', 'local static thread guard'),
    ('?go@?A0x12345678@@YAXXZ', "`anonymous namespace'::go", 'function', ''),
    ('?go@?A0x12345678@bird@@YAXXZ', "bird::`anonymous namespace'::go", 'function', ''),
    ('?go@?A@bird@@YAXXZ', "bird::`anonymous namespace'::go", 'function', ''),
    ('?go@<lambda_0123>@@QEBAXXZ', '<lambda_0123>::go', 'function', ''),
    ('??R<lambda_0123>@?1??go@@YAXXZ@QEBA@XZ', "`go'::`2'::<lambda_0123>::operator()", 'function', 'operator'),
    ('??R<lambda_1>@?0??make@bird@@YA?A?<auto>@@XZ@QEBA@XZ', "`bird::make'::`1'::<lambda_1>::operator()", 'function', 'operator'),
    ('?make@bird@@YA?A?<auto>@@XZ', 'bird::make', 'function', ''),
    ('?make@bird@@YA?A_PXZ', 'bird::make', 'function', ''),
    ('?make@bird@@YA?A_TXZ', 'bird::make', 'function', ''),
    ('?make@bird@@YA@XZ', 'bird::make', 'function', ''),
    ('?make@bird@@YAXHHZZ', 'bird::make', 'function', ''),
    ('?make@bird@@YAXVEgg@1@0PEAV21@1@Z', 'bird::make', 'function', ''),
    ('?set@?$Box@V?$Pair@HM@bird@@@@QEAAXV?$Pair@HM@bird@@0@Z', 'Box<bird::Pair<int,float> >::set', 'function', ''),
    ('?x$initializer$@@3P6AXXZEA', 'x$initializer$', 'data', 'initializer pointer'),
    ('?dtor$0@?0??go@@YAXXZ@4HA', "`go'::`1'::dtor$0", 'other', 'exception funclet'),
    ('?catch$2@?0??go@@YAXXZ@4HA', "`go'::`1'::catch$2", 'other', 'exception funclet'),
    ('?fin$0@?0??go@@YAXXZ@4HA', "`go'::`1'::fin$0", 'other', 'exception funclet'),
    ('??_GCrow@@UEAAPEAXI@Z', "Crow::`scalar deleting destructor'", 'function', 'scalar deleting destructor'),
    ('??_DCrow@@QEAAXXZ', "Crow::`vbase destructor'", 'function', 'vbase destructor'),
    ('??_FCrow@@QEAAXXZ', "Crow::`default constructor closure'", 'function', 'default constructor closure'),
    ('plain', 'plain', 'other', ''),
    ('__real@3f800000', '__real@3f800000', 'other', 'constant'),
    ('_go@4', '_go@4', 'other', ''),
    ('$LN5', '$LN5', 'other', 'label'),
    ('?go@@$$FYAXXZ', 'go', 'function', ''),
    ('?go@@$$J0YAXXZ', 'go', 'function', ''),
    ('?go@@$$hYAXXZ', 'go', 'function', ''),
    ('?go@@YAXV?$Box@$$A6AXXZ@@@Z', 'go', 'function', ''),
    ('??_7?$Box@V?$Pair@HV?$Pair@HM@@@@@@6B@', "Box<Pair<int,Pair<int,float> > >::`vftable'", 'vftable', 'vftable'),
    ('??$go@$$A6AXXZ@?$Box@H@bird@@SAX$$QEAH@Z', 'bird::Box<int>::go<void __cdecl(void)>', 'function', ''),
    ('??$go@V<lambda_1>@?1??run@Crow@@QEAAXXZ@@@YAXXZ', "go<`Crow::run'::`2'::<lambda_1> >", 'function', ''),
    ('?go@@YAXQEAY01H@Z', 'go', 'function', ''),
    ('??BCrow@@QEBA?A?<auto>@@XZ', 'Crow::operator <auto>', 'function', 'conversion operator'),
    ('??BCrow@@QEBAP6APEAHXZXZ', 'Crow::operator int * __ptr64 (__cdecl*)(void)', 'function', 'conversion operator'),
    ('??BCrow@@QEBAAEAY02HXZ', 'Crow::operator int (& __ptr64)[3]', 'function', 'conversion operator'),
    ('??$f@Q6AP6AHXZXZ@@YAXXZ', 'f<int (__cdecl*(__cdecl*const)(void))(void)>', 'function', ''),
    ('??$f@P6AP8Crow@@EAAHXZXZ@@YAXXZ', 'f<int (__cdecl Crow::*(__cdecl*)(void))(void) __ptr64>', 'function', ''),
    ('??$f@$$A6AP6AHXZXZ@@YAXXZ', 'f<int (__cdecl*__cdecl(void))(void)>', 'function', ''),
    ('??$f@P6A?AVEgg@@XZ@@YAXXZ', 'f<Egg (__cdecl*)(void)>', 'function', ''),
    ('??$f@P6A?BVEgg@@XZ@@YAXXZ', 'f<Egg const (__cdecl*)(void)>', 'function', ''),
    ('??$f@P6AQEAHXZ@@YAXXZ', 'f<int * __ptr64 (__cdecl*)(void)>', 'function', ''),
    ('??$f@P6APEAHXZ@@YAXXZ', 'f<int * __ptr64 (__cdecl*)(void)>', 'function', ''),
    ('??$f@P6AAEBHXZ@@YAXXZ', 'f<int const & __ptr64 (__cdecl*)(void)>', 'function', ''),
    ('??$f@PAH@@YAXXZ', 'f<int *>', 'function', ''),
    ('??$f@PAPAH@@YAXXZ', 'f<int * *>', 'function', ''),
    ('??$f@PEAY02P6AXXZ@@YAXXZ', 'f<void (__cdecl*(* __ptr64)[3])(void)>', 'function', ''),
    ('??$f@$$BY02P6AXXZ@@YAXXZ', 'f<void (__cdecl*[3])(void)>', 'function', ''),
    ('??$f@$$BY02PEAH@@YAXXZ', 'f<int * __ptr64 [3]>', 'function', ''),
    ('??$f@$MW4Mode@@00@@YAXXZ', 'f<1>', 'function', ''),
    ('??$f@$M$$CBH01@@YAXXZ', 'f<2>', 'function', ''),
    ('??$f@$1?b@@3HA$0A@@@YAXXZ', 'f<&b,0>', 'function', ''),
    # every other operator, special name and calling convention, once
    ('??2Crow@@QEAAXXZ', 'Crow::operator new', 'function', 'operator'),
    ('??3Crow@@QEAAXXZ', 'Crow::operator delete', 'function', 'operator'),
    ('??4Crow@@QEAAXXZ', 'Crow::operator=', 'function', 'operator'),
    ('??5Crow@@QEAAXXZ', 'Crow::operator>>', 'function', 'operator'),
    ('??6Crow@@QEAAXXZ', 'Crow::operator<<', 'function', 'operator'),
    ('??7Crow@@QEAAXXZ', 'Crow::operator!', 'function', 'operator'),
    ('??8Crow@@QEAAXXZ', 'Crow::operator==', 'function', 'operator'),
    ('??9Crow@@QEAAXXZ', 'Crow::operator!=', 'function', 'operator'),
    ('??ACrow@@QEAAXXZ', 'Crow::operator[]', 'function', 'operator'),
    ('??CCrow@@QEAAXXZ', 'Crow::operator->', 'function', 'operator'),
    ('??DCrow@@QEAAXXZ', 'Crow::operator*', 'function', 'operator'),
    ('??ECrow@@QEAAXXZ', 'Crow::operator++', 'function', 'operator'),
    ('??FCrow@@QEAAXXZ', 'Crow::operator--', 'function', 'operator'),
    ('??GCrow@@QEAAXXZ', 'Crow::operator-', 'function', 'operator'),
    ('??HCrow@@QEAAXXZ', 'Crow::operator+', 'function', 'operator'),
    ('??ICrow@@QEAAXXZ', 'Crow::operator&', 'function', 'operator'),
    ('??JCrow@@QEAAXXZ', 'Crow::operator->*', 'function', 'operator'),
    ('??KCrow@@QEAAXXZ', 'Crow::operator/', 'function', 'operator'),
    ('??LCrow@@QEAAXXZ', 'Crow::operator%', 'function', 'operator'),
    ('??MCrow@@QEAAXXZ', 'Crow::operator<', 'function', 'operator'),
    ('??NCrow@@QEAAXXZ', 'Crow::operator<=', 'function', 'operator'),
    ('??OCrow@@QEAAXXZ', 'Crow::operator>', 'function', 'operator'),
    ('??PCrow@@QEAAXXZ', 'Crow::operator>=', 'function', 'operator'),
    ('??QCrow@@QEAAXXZ', 'Crow::operator,', 'function', 'operator'),
    ('??RCrow@@QEAAXXZ', 'Crow::operator()', 'function', 'operator'),
    ('??SCrow@@QEAAXXZ', 'Crow::operator~', 'function', 'operator'),
    ('??TCrow@@QEAAXXZ', 'Crow::operator^', 'function', 'operator'),
    ('??UCrow@@QEAAXXZ', 'Crow::operator|', 'function', 'operator'),
    ('??VCrow@@QEAAXXZ', 'Crow::operator&&', 'function', 'operator'),
    ('??WCrow@@QEAAXXZ', 'Crow::operator||', 'function', 'operator'),
    ('??XCrow@@QEAAXXZ', 'Crow::operator*=', 'function', 'operator'),
    ('??YCrow@@QEAAXXZ', 'Crow::operator+=', 'function', 'operator'),
    ('??ZCrow@@QEAAXXZ', 'Crow::operator-=', 'function', 'operator'),
    ('??_0Crow@@QEAAXXZ', 'Crow::operator/=', 'function', 'operator'),
    ('??_1Crow@@QEAAXXZ', 'Crow::operator%=', 'function', 'operator'),
    ('??_2Crow@@QEAAXXZ', 'Crow::operator>>=', 'function', 'operator'),
    ('??_3Crow@@QEAAXXZ', 'Crow::operator<<=', 'function', 'operator'),
    ('??_4Crow@@QEAAXXZ', 'Crow::operator&=', 'function', 'operator'),
    ('??_5Crow@@QEAAXXZ', 'Crow::operator|=', 'function', 'operator'),
    ('??_6Crow@@QEAAXXZ', 'Crow::operator^=', 'function', 'operator'),
    ('??_UCrow@@QEAAXXZ', 'Crow::operator new[]', 'function', 'operator'),
    ('??_VCrow@@QEAAXXZ', 'Crow::operator delete[]', 'function', 'operator'),
    ('??_8Crow@@6B@', "Crow::`vbtable'", 'vbtable', 'vbtable'),
    ('??_ECrow@@QEAAXXZ', "Crow::`vector deleting destructor'", 'function', 'vector deleting destructor'),
    ('??_GCrow@@QEAAXXZ', "Crow::`scalar deleting destructor'", 'function', 'scalar deleting destructor'),
    ('??_H@YAXPEAX_KHP6AX0@Z@Z', "`vector constructor iterator'", 'function', 'vector constructor iterator'),
    ('??_I@YAXPEAX_KHP6AX0@Z@Z', "`vector destructor iterator'", 'function', 'vector destructor iterator'),
    ('??_J@YAXPEAX_KHP6AX0@Z@Z', "`vector vbase constructor iterator'", 'function', 'vector vbase constructor iterator'),
    ('??_KCrow@@QEAAXXZ', "Crow::`virtual displacement map'", 'other', 'virtual displacement map'),
    ('??_L@YAXPEAX_KHP6AX0@Z@Z', "`eh vector constructor iterator'", 'function', 'eh vector constructor iterator'),
    ('??_M@YAXPEAX_KHP6AX0@Z@Z', "`eh vector destructor iterator'", 'function', 'eh vector destructor iterator'),
    ('??_N@YAXPEAX_KHP6AX0@Z@Z', "`eh vector vbase constructor iterator'", 'function', 'eh vector vbase constructor iterator'),
    ('??_XCrow@@QEAAXXZ', "Crow::`placement delete closure'", 'function', 'placement delete closure'),
    ('??_YCrow@@QEAAXXZ', "Crow::`placement delete[] closure'", 'function', 'placement delete[] closure'),
    ('??__A@YAXPEAX_KHP6AX0@Z@Z', "`managed vector constructor iterator'", 'function', 'managed vector constructor iterator'),
    ('??__B@YAXPEAX_KHP6AX0@Z@Z', "`managed vector destructor iterator'", 'function', 'managed vector destructor iterator'),
    ('??__C@YAXPEAX_KHP6AX0@Z@Z', "`eh vector copy constructor iterator'", 'function', 'eh vector copy constructor iterator'),
    ('??__D@YAXPEAX_KHP6AX0@Z@Z', "`eh vector vbase copy constructor iterator'", 'function', 'eh vector vbase copy constructor iterator'),
    ('??__G@YAXPEAX_KHP6AX0@Z@Z', "`vector copy constructor iterator'", 'function', 'vector copy constructor iterator'),
    ('??__H@YAXPEAX_KHP6AX0@Z@Z', "`vector vbase copy constructor iterator'", 'function', 'vector vbase copy constructor iterator'),
    ('??__I@YAXPEAX_KHP6AX0@Z@Z', "`managed vector copy constructor iterator'", 'function', 'managed vector copy constructor iterator'),
    ('??$f@P6AXXZ@@YAXXZ', 'f<void (__cdecl*)(void)>', 'function', ''),
    ('??$f@P6BXXZ@@YAXXZ', 'f<void (__cdecl*)(void)>', 'function', ''),
    ('??$f@P6CXXZ@@YAXXZ', 'f<void (__pascal*)(void)>', 'function', ''),
    ('??$f@P6DXXZ@@YAXXZ', 'f<void (__pascal*)(void)>', 'function', ''),
    ('??$f@P6EXXZ@@YAXXZ', 'f<void (__thiscall*)(void)>', 'function', ''),
    ('??$f@P6FXXZ@@YAXXZ', 'f<void (__thiscall*)(void)>', 'function', ''),
    ('??$f@P6GXXZ@@YAXXZ', 'f<void (__stdcall*)(void)>', 'function', ''),
    ('??$f@P6HXXZ@@YAXXZ', 'f<void (__stdcall*)(void)>', 'function', ''),
    ('??$f@P6IXXZ@@YAXXZ', 'f<void (__fastcall*)(void)>', 'function', ''),
    ('??$f@P6JXXZ@@YAXXZ', 'f<void (__fastcall*)(void)>', 'function', ''),
    ('??$f@P6MXXZ@@YAXXZ', 'f<void (__clrcall*)(void)>', 'function', ''),
    ('??$f@P6NXXZ@@YAXXZ', 'f<void (__clrcall*)(void)>', 'function', ''),
    ('??$f@P6OXXZ@@YAXXZ', 'f<void (__eabi*)(void)>', 'function', ''),
    ('??$f@P6PXXZ@@YAXXZ', 'f<void (__eabi*)(void)>', 'function', ''),
    ('??$f@P6QXXZ@@YAXXZ', 'f<void (__vectorcall*)(void)>', 'function', ''),
]

# Correct here, wrong in undname: it takes `$S1` for a template, a variable template for a nested symbol, and the first
# letter of a member whose initializer pointer this is for an operator code.
BETTER_THAN_UNDNAME = [
    ('??__E?$Var@H@bird@@YAXXZ', "bird::`dynamic initializer for 'Var<int>''", 'function', 'dynamic initializer'),
    ('??__F?$Var@H@@YAXXZ', "`dynamic atexit destructor for 'Var<int>''", 'function', 'dynamic atexit destructor'),
    ('?$S1@@3HA', '$S1', 'data', ''),
    ('??x$initializer$@Crow@@2P6AXXZEA@@3P6AXXZEA', 'Crow::x$initializer$', 'data', 'initializer pointer'),
    ('??MALE$initializer$@Crow@@2P6AXXZEA@@3P6AXXZEA', 'Crow::MALE$initializer$', 'data', 'initializer pointer'),
]

UNKNOWN = [
    "", "?", "??", "?go@", "?go@@YAX", "?go@@YAXH", "?go@@YAX9@Z", "?go@@YAXXZjunk", "?go@@YAXHH@Z.x", "??0@QEAA@XZ",
    "?go@5@YAXXZ",                                          # a back-reference to a name that was never given
    "?go@?Ib@c@@QEAAXXZ",                                   # an interface scope: not supported
    "??@0123456789abcdef0123456789abcdef@",                 # an over-long name, stored as its hash
    "??_C@_03ABCDEFGH@abc",                                 # cut short
    "?go@@YAXXZ\0",
    "?f@@YAXH0@Z",                                          # a one-letter type takes no back-reference slot
    "??$f@$0BAAAAAAAAAAAAAAAA@@@YAXXZ",                     # a number of more than 64 bits
    "??$f@$$BYA@H@@YAXXZ", "??$f@$$BYCB@H@@YAXXZ",          # an array of 0 and of 33 dimensions
    "??_7Crow@@3HA", "??_8Crow@@3HA", "?v@@6B@", "?v@@8", "?v@@51",     # name and type do not go together
    "?go@1Crow@@YAXXZ", "?f@@YAXV5@@Z", "?f@@YAXVa?b@@@Z",         # a part with `?`, a class that is not there
    "??$f@$GCrow@@A@A@@@YAXXZ", "??$f@$ICrow@@A@A@A@@@YAXXZ",           # virtual-base member pointers: not supported
    "?f@@YSXXZ", "?f@@YAXP$AAVCrow@@@Z",                    # __swiftcall and C++/CLI handles: not supported
]


class MsvcNameTest(unittest.TestCase):
    def test_names_kinds_and_specials(self):
        for mangled, name, kind, special in CASES + BETTER_THAN_UNDNAME:
            with self.subTest(mangled):
                d = msvcname.decode(mangled)
                self.assertIsNotNone(d)
                self.assertEqual((d.name, d.kind, d.special), (name, kind, special))
                self.assertTrue(d.name.endswith(d.leaf))

    def test_scope_and_leaf(self):
        for mangled, scope, leaf in [
            ("?go@Crow@bird@@QEAAXXZ", "bird::Crow", "go"),
            ("?go@@YAXXZ", "", "go"),
            ("??0?$Box@PEAVCrow@bird@@@bird@@QEAA@XZ", "bird::Box<bird::Crow * __ptr64>", "Box<bird::Crow * __ptr64>"),
            ("??$go@V?$Pair@HM@bird@@@Crow@bird@@SAXXZ", "bird::Crow", "go<bird::Pair<int,float> >"),
            ("??_7Crow@bird@@6BEgg@1@@", "bird::Crow", "`vftable'"),
        ]:
            with self.subTest(mangled):
                d = msvcname.decode(mangled)
                self.assertEqual((d.scope, d.leaf), (scope, leaf))

    def test_unknown_input_gives_none(self):
        for mangled in UNKNOWN:
            with self.subTest(mangled):
                self.assertIsNone(msvcname.decode(mangled))

    def test_limits(self):
        longest = 16384
        self.assertIsNotNone(msvcname.decode("?" + "y" * (longest - 8) + "@@YAXXZ"))
        self.assertIsNone(msvcname.decode("?" + "y" * (longest - 7) + "@@YAXXZ"))
        self.assertIsNotNone(msvcname.decode("x" * longest))
        self.assertIsNone(msvcname.decode("x" * (longest + 1)))
        # the name table holds ten names, and so does the table of parameter types
        scopes = "@".join("abcdefghijk")
        self.assertEqual(msvcname.decode("?go@" + scopes + "@@YAXV9@@Z").leaf, "go")
        ten = "".join("PEA" + c for c in "CDEFGHIJKM")
        self.assertIsNotNone(msvcname.decode("?f@@YAX" + ten + "9@Z"))
        # numbers up to 64 bits, arrays up to 32 dimensions
        self.assertEqual(msvcname.decode("??$f@$0PPPPPPPPPPPPPPPP@@@YAXXZ").name, "f<18446744073709551615>")
        self.assertIsNotNone(msvcname.decode("??$f@$$BYCA@" + "0" * 32 + "H@@YAXXZ"))

    def test_hostile_input_ends_quickly(self):
        def member_pointers(letters, count, tail="H@Z"):
            return "?f@@YAXV" + "y" * letters + "@@" + "PEQ1@" * count + tail

        hostile = [
            "?" * 60000, "??$f@" * 12000, "?a@" + "?1?" * 20000, "?f@@YA" + "P6A" * 20000, "??__E" * 13000,
            "?f@@YAXV?$a@" + "V1@" * 20000, "?f@@YAX$0" + "P" * 60000, "x" * 70000,
            "?f@@YAX" + "V?$a@" * 9000,
            # a class with a long name, and pointers to members of it: each adds the name again
            member_pointers(60000, 300), member_pointers(30000, 300), member_pointers(14000, 300), member_pointers(2000, 300),
            "??$f@V" + "y" * 10000 + "@@" + ("$MPEQ1@" + "PEQ1@" * 239 + "H00") * 42 + "@@YAXXZ",
            "??$f@V" + "y" * 2000 + "@@" + ("$M" + "PEQ1@" * 240 + "H00") * 11 + "@@YAXXZ",
            "?v@@3PEQ" + "y" * 14000 + "@@" + "PEQ1@" * 300 + "HEA",
            # text that stays under the limit for one piece but is written again and again, then thrown away
            "??$f@V" + "y" * 8000 + "@@" + "$MV1@00" * 1100 + "@@YAXXZ",
            "?f@@YAXPEQ" + "y" * 12000 + "@@" + "?B" * 1000 + "H@Z",
        ]
        for mangled in hostile:
            started = time.perf_counter()
            with self.subTest(mangled[:60], length=len(mangled)):
                self.assertIsNone(msvcname.decode(mangled))
                self.assertLess(time.perf_counter() - started, 0.25)       # a few ms; the rest is for a busy machine
        # the same shapes at a size that is allowed: the answer is bounded too
        for mangled in [member_pointers(40, 100), "?f@@YAX" + "PEA" * 200 + "H@Z", "??$f@" + "V1@" * 5000 + "@@YAXXZ"]:
            started = time.perf_counter()
            d = msvcname.decode(mangled)
            self.assertLess(time.perf_counter() - started, 0.25)
            self.assertLessEqual(len(d.name) if d else 0, 16384)
        # each template repeats the one before it ten times
        text = "V?$a@H@@"
        for letter in "bcdefghi":
            text = "V?$" + letter + "@" + text * 10 + "@@"
            if len(text) > 16000:
                break
            d = msvcname.decode("?f@@YAX" + text + "@Z")
            self.assertLessEqual(len(d.name) if d else 0, 16384)

    def test_hostile_input_takes_little_memory(self):
        # as long as is allowed: a check that is missing costs 50 MB and more here
        for letters in (1000, 6000):
            count = (16300 - letters) // 5
            for mangled in ["?f@@YAXPEQ" + "y" * letters + "@@" + "PEQ1@" * count + "H@Z",
                            "?f@@YAXV" + "y" * letters + "@@" + "PEQ1@" * count + "H@Z",
                            "?f@@YAXP8" + "y" * letters + "@@EAAXXZ" + "P81@EAAXXZ" * (count // 2) + "@Z",
                            "?f@@YAXP8" + "y" * letters + "@@EAA" + "P81@EAA" * (count // 2) + "X" + "XZ" * (count // 2) + "XZ@Z"]:
                with self.subTest(mangled[:20], letters=letters):
                    self.assertLessEqual(len(mangled), 16384)
                    tracemalloc.start()
                    try:
                        self.assertIsNone(msvcname.decode(mangled))
                        self.assertLess(tracemalloc.get_traced_memory()[1], 8_000_000)
                    finally:
                        tracemalloc.stop()

    def test_work_is_counted(self):
        parser = msvcname._Parser("")
        for _ in range(msvcname._MAX_WORK // 1000):
            parser._grown("x" * 1000)
        with self.assertRaises(msvcname._Fail):
            parser._grown("x" * 1000)
        with self.assertRaises(msvcname._Fail):
            msvcname._Parser("")._grown("x" * (msvcname._MAX_TEXT + 1))

    def test_every_table_entry_has_a_case(self):
        names = {name for _, name, _, _ in CASES}
        for text in msvcname._OPERATORS.values():
            self.assertTrue(any(text == n or n.endswith("::" + text) for n in names), text)
        specials = {special for _, _, _, special in CASES}
        self.assertEqual(set(msvcname._SPECIALS.values()) - specials, set())
        for code, text in msvcname._CALL_CONV.items():
            self.assertIn(("??$f@P6" + code + "XXZ@@YAXXZ", "f<void (" + text + "*)(void)>", "function", ""), CASES)

    @unittest.skipUnless(sys.platform == "win32", "dbghelp.dll is part of Windows")
    def test_agrees_with_dbghelp(self):
        import ctypes
        from ctypes import wintypes

        fn = ctypes.WinDLL("dbghelp.dll").UnDecorateSymbolNameW
        fn.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        fn.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(4096)
        for mangled, name, _kind, _special in CASES:
            with self.subTest(mangled):
                n = fn(mangled, buf, len(buf), 0x1000)      # UNDNAME_NAME_ONLY
                self.assertEqual(buf[:n], name)

    def test_importers_and_twins_use_the_decoder(self):
        self.assertEqual(importers._msvc_clean_name("?get@?$Box@V?$Pair@HM@bird@@@bird@@QEAAHXZ"),
                         ("bird::Box<bird::Pair<int,float> >::get", "bird::Box<bird::Pair<int,float> >"))
        self.assertEqual(importers._msvc_clean_name("?go@Crow@bird@@QEAAXXZ.cold"), ("bird::Crow::go", "bird::Crow"))
        twin = facts.normalize_twin_key("?call@?$Function@$$A6AXH@Z@bird@@QEAAXH@Z")
        self.assertEqual(twin, ("bird::function::call", "bird::Function::call"))
        self.assertEqual(facts.normalize_twin_key("bird::Function<void __cdecl(int),24>::call"), twin)
        self.assertEqual(facts.normalize_twin_key("??_7Crow@@6B@"), ("", ""))


if __name__ == "__main__":
    unittest.main()
