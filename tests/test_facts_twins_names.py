"""Twin keys and address lookups. Every name here is invented; none comes from a real program."""
from __future__ import annotations

import pathlib
import sys
import tempfile
import time
import unittest
from html.parser import HTMLParser

from odl import brief, facts, mcp_compact, msvcname, profiles, server, store, web_auth

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_msvcname import BETTER_THAN_UNDNAME, CASES  # noqa: E402


def key(name: str) -> str:
    return facts.normalize_twin_key(name)[0]


def build(folder: pathlib.Path, project: str, rows: list[tuple[int, int, str]]) -> None:
    facts.build_facts_db(
        folder / f"{project}.sqlite3", meta={"profile": project, "source": "invented"},
        functions=[{"target_ref": hex(ea), "size": size, "name": name} for ea, size, name in rows])


class TwinKeyTest(unittest.TestCase):
    def test_mangled_and_decoded_forms_have_one_key(self):
        for mangled, name, _kind, _special in CASES + BETTER_THAN_UNDNAME:
            with self.subTest(mangled):
                self.assertEqual(facts.normalize_twin_key(mangled), facts.normalize_twin_key(name))

    def test_own_allocation_operators_keep_their_class(self):
        for code, op in [("2", "new"), ("3", "delete"), ("_U", "new[]"), ("_V", "delete[]")]:
            with self.subTest(op):
                want = ("bird::crow::operator " + op, "bird::Crow::operator " + op)
                self.assertEqual(facts.normalize_twin_key(f"??{code}Crow@bird@@SAPEAX_K@Z"), want)
                self.assertEqual(facts.normalize_twin_key(f"bird::Crow::operator {op}"), want)
                self.assertEqual(facts.normalize_twin_key(f"public: static void * __ptr64 __cdecl bird::Crow::operator {op}(unsigned __int64)"), want)
                self.assertEqual(key(f"??{code}@YAPEAX_K@Z"), f"operator {op}")
        self.assertEqual(key("__nw__4CrowFUl"), "crow::operator new")
        self.assertEqual(key("_ZN4CrownwEm"), "crow::operator new")

    def test_operator_symbols_are_read_whole(self):
        for text in msvcname._OPERATORS.values():
            sign = text.removeprefix("operator")
            if sign[0] == " ":
                continue
            with self.subTest(text):
                self.assertEqual(key("Crow::" + text), "crow::" + text)
                self.assertEqual(key(f"bool __cdecl Crow::{text}(int)const __ptr64"), "crow::" + text)
                self.assertEqual(key(f"Crow::{text}<int>"), "crow::" + text)
                close = " >" if sign.endswith(">") else ">"         # as undname writes it
                self.assertEqual(key(f"bird::f<&Crow::{text}{close}"), "bird::f")
                self.assertEqual(key(f"bird::Box<&Crow::{text},Pair<int,int> >::go"), "bird::box::go")
        # two operators that can only be read in their shorter form
        self.assertEqual(key("bird::Box<&Crow::operator>>::Pair<&Crow::operator>>::go"), "bird::box::pair::go")
        self.assertEqual(key("bird::Box<Pair<&Crow::operator>>,&Crow::operator<<>::go"), "bird::box::go")
        self.assertEqual(key("Crow::operator ()"), "crow::operator()")
        self.assertEqual(key("Crow::my_operator<int>"), "crow::my_operator")

    def test_names_that_must_not_have_a_twin(self):
        for name in [
            "??BCrow@@QEBA_NXZ", "Crow::operator bool", "??BCrow@@QEBAPEBDXZ", "Crow::operator bird::Egg", "_ZNK4CrowcvbEv",
            "??R<lambda_1>@@QEBAXXZ", "<lambda_1>::operator()", "bird::<lambda_1>::go", "lambda_0a1b::operator()",
            "bird::<unnamed-type-u>::go", "void __cdecl <lambda_1>::go(int)", "<lambda_1>::operator new", "<lambda_1>::operator delete[]",
            # lambdas as older GCC and as IDA write them
            "bool __lambda0::operator()(int) const", "bird::__lambda12::operator()(int) const", "bird::_lambda_1_::operator()",
            "_lambda_0123456789abcdef0123456789abcdef_::operator()", "lambda_0a1b_::operator()", "bird::go(int)::__lambda0::operator()() const",
            "?go@Local@?1??run@Crow@@QEAAXXZ@QEAAXXZ", "`Crow::run'::`2'::Local::go",
            "`public: void __cdecl Crow::run(void)'::`2'::Local::go",
            "??_GCrow@@UEAAPEAXI@Z", "Crow::`scalar deleting destructor'", "??_ECrow@@UEAAPEAXI@Z",
            "public: virtual void * __ptr64 __cdecl Crow::`vector deleting destructor'(unsigned int) __ptr64",
            "??__Ex@bird@@YAXXZ", "bird::`dynamic initializer for 'x''", "??__Fx@@YAXXZ",
            "`dynamic atexit destructor for 'x''", "bird::x$initializer$", "$E12", "__real@3f800000",
            "??8@YA_NAEBVCrow@@0@Z", "operator==",                  # only the parameters tell free operators apart
            "bird::operator \"\" _deg", "bird::operator co_await",
            "void", "int (__cdecl*bird::make(int))(void)", "Box<int", "a>b", "std::D::DU?$traits::text::go", "I$0A::Box::go",
            # a type local to a function, as a template argument
            "?go@?$Box@VLocal@?1??fly@Wren@@QEAAXXZ@@bird@@QEAAXXZ", "bird::Box<`Wren::fly'::`2'::Local>::go",
        ]:
            with self.subTest(name):
                self.assertEqual(facts.normalize_twin_key(name), ("", ""))

    def test_a_lambda_in_a_whole_declaration_has_no_class(self):
        for owner in ["<lambda_1>", "<unnamed-type-u>", "bird::<lambda_1>", "`anonymous namespace'::<lambda_1>"]:
            for before in ["public: void __cdecl ", "public: bool __cdecl ", "auto ", "Egg ", "Egg * ", "Egg *", "bird::Egg & __ptr64 __cdecl ",
                           "class bird::Box<int> __cdecl "]:
                for leaf in ["operator()(int)const __ptr64", "operator()<int>(int)", "operator new(unsigned __int64)", "operator=(int)", "go(int)"]:
                    with self.subTest(before + owner + "::" + leaf):
                        self.assertEqual(key(before + owner + "::" + leaf), "")
        for name in ["__cdecl::operator()", "void::operator()", "auto::operator new", "bool<lambda_1>::operator()", "void::go", "bird::auto::go"]:
            with self.subTest(name):
                self.assertEqual(key(name), "")
        # a named class keeps its key, and so does one whose template argument is a lambda
        self.assertEqual(key("public: void __cdecl bird::Crow::operator()(int)const __ptr64"), "bird::crow::operator()")
        self.assertEqual(key("public: void __cdecl bird::Box<<lambda_1> >::operator()(int)const __ptr64"), "bird::box::operator()")
        for name in ["bird::lambda_count", "bird::Lambda1::go", "bird::__lambda_go"]:         # these are only called so
            with self.subTest(name):
                self.assertEqual(key(name), name.lower())

    def test_names_local_to_a_function_do_not_get_its_key(self):
        for name in ["nest::Wren::go()::{lambda()#1}::operator()() const", "nest::Wren::go() const::{lambda(int)#2}::operator()(int) const",
                     "nest::Wren::go()::'lambda'()::operator()() const", "nest::Wren::go(int)::Local::fly()", "nest::Wren::go(int)::Local::Local()",
                     "nest::Wren::go(void (*)(int))::Local::fly()", "nest::go(int)::<lambda(int)>", "nest::go<int>(int)::Local::operator->()",
                     "nest::Wren::operator()(int)::Local::fly()", "_ZZN4nest4Wren2goEvENKUlvE_clEv", "nest::Wren::go(int) [part-1]::Local::fly()",
                     "nest::Wren::go(int", "nest::Wren::go(void (*)(int)"]:                       # cut short: what followed is not known
            with self.subTest(name):
                self.assertEqual(key(name), "")
        for name in ["nest::Wren::go(nest::Egg) const", "nest::Wren::go(void (*)(nest::Egg), int)", "nest::Wren::go(int nest::Egg::*)",
                     "auto nest::Wren::go(int) -> nest::Egg", "nest::Wren::go(__int64 *)", "nest::Wren::go(nest::Egg*)", "nest::Wren::go const",
                     "nest::Wren::go(int) [clone .constprop.0]", "nest::(anonymous namespace)::Wren::go(int)"]:
            with self.subTest(name):
                self.assertEqual(key(name), "nest::wren::go")

    def test_a_returned_type_is_not_the_name(self):
        for name in ["nest::Egg (__cdecl*nest::make(int))(void)", "nest::Egg (*nest::make(int))()", "nest::Egg (& __ptr64 __cdecl nest::eggs(void))[3]",
                     "nest::Egg (__cdecl nest::Wren::*nest::pick(int))(void)", "nest::Egg (nest::Wren::*nest::pick(int))()",
                     "Egg (__stdcall*make(int))(void)", "Egg (__thiscall Wren::*make(int))(void)", "Egg (__vectorcall*make(int))(void)",
                     # the class of the member pointer is a template, with spaces, commas and brackets of its own
                     "class Egg (__cdecl Box<class Box<int> >::*__cdecl make(int))(int)", "Egg (Box<int, int>::*make<int>(int))(int)",
                     "Egg (nest::Box<void (*)(int), int *>::*nest::make(int))(int)", "Egg (Box<&Wren::operator> >::*make(int))(int)"]:
            with self.subTest(name):
                self.assertEqual(key(name), "")
        for name in ["void hatch(Box<int, int> const &)", "Egg hatch(int Box<int, int>::*, Egg *)", "Egg * hatch(nest::Box<Box<int> >&&, int)"]:
            with self.subTest(name):
                self.assertEqual(key(name), "hatch")

    def test_brackets_that_are_no_parameter_list(self):
        for name in ["decltype(auto) __cdecl dee<int>(int)", "decltype(auto) nest::dee(int)", "decltype (x) sing<int>(int)", "int alignas(16) go(int)",
                     "__attribute__((noinline)) go(int)", "__declspec(noinline) go(int)", "__typeof__ (x) go(int)", "typeof(x) go(int)",
                     "explicit(true) Wren(int)", "noexcept(true) go(int)"]:
            with self.subTest(name):
                self.assertEqual(key(name), "")
        for name, want in [("nest::decltype_of(int)", "nest::decltype_of"), ("explicit nest::Wren::Wren(int)", "nest::wren::wren"),
                           ("int hatch(decltype(nullptr))", "hatch")]:
            with self.subTest(name):
                self.assertEqual(key(name), want)

    def test_what_gcc_makes_for_a_name_does_not_get_its_key(self):
        for what in ["vtable for", "VTT for", "construction vtable for", "typeinfo for", "typeinfo name for", "guard variable for", "TLS init function for",
                     "TLS wrapper function for", "reference temporary #0 for", "invocation function for block in", "global constructors keyed to",
                     "global destructors keyed to"]:
            for name in ["Crow", "nest::Crow", "nest::Crow<int>::go(int)"]:
                with self.subTest(what + " " + name):
                    self.assertEqual(key(what + " " + name), "")
        self.assertEqual(key("void nest::Crow::for_each(int)"), "nest::crow::for_each")
        self.assertEqual(key("keyed nest::to(int)"), "nest::to")
        self.assertEqual(key("non-virtual thunk to nest::Crow::go()"), key("_ZThn16_N4nest4Crow2goEv"))       # as in its mangled form

    def test_itanium_names(self):
        self.assertEqual(key("_ZN4nest3BoxI4WrenLb"), "")
        for name in ["_ZN4nest3BoxI4WrenE2goEv", "_ZN4nest3BoxIPK4WrenfE2goEv", "_ZN4nest3BoxI4PairIifEE2goEv", "_ZN4nest3BoxIDnDsE2goEv",
                     "_ZN4nest3BoxIDpT_E2goEv", "_ZN4nest3BoxIiS0_T_T0_E2goEv"]:
            with self.subTest(name):
                self.assertEqual(key(name), "nest::box::go")
        # the end of these template arguments is not where the reader takes it to be, which left the class alone
        for name in ["_ZN3BoxIN4nest4WrenEE2goEv", "_ZN3BoxIFvvEE4stopEv", "_ZN3BoxILi5EE2goEv", "_ZN3BoxIJifEE2goEv", "_ZN3BoxIXadL_Z2govEEE2goEv",
                     "_ZN3BoxILi0EE2goEv", "_ZN3BoxILb1EE2goEv", "_ZN3BoxIDtfp_EE2goEv",
                     # a vector type: its number is not the length of a name
                     "_ZN3VecIDv8_sE3addIiEEvv", "_ZN3VecIDv4_fE3addEv", "_ZN3VecIDv4_fE3getIiEEvT_", "_ZN4nest3VecIPDv2_dE3addEv"]:
            with self.subTest(name):
                self.assertEqual(key(name), "")
        self.assertEqual(facts.decode_itanium_mangled("_ZN4Crow4CrowC1Ev"), ("Crow::Crow::Crow", "Crow::Crow"))
        self.assertEqual(facts.decode_itanium_mangled("_ZN4CrowC1IiEET_"), ("Crow::Crow", "Crow"))
        self.assertEqual(facts.decode_itanium_mangled("_ZN4CrowD0Ev"), ("Crow::~Crow", "Crow"))
        for codes in ["C1", "C2", "C3", "D0", "D1", "D2", "C1D1", "D1C1", "C1IiE"]:
            with self.subTest(codes):
                name = "_ZN4000" + "y" * 4000 + codes * 4000 + "E"
                self.assertLessEqual(len(facts.decode_itanium_mangled(name)[0]), 8003)
                self.assertEqual(key("_ZN4Crow" + codes * 2 + "Ev"), "")

    def test_unnamed_namespaces_keep_what_is_around_them(self):
        for name in ["?hatch@?A0x12345678@bird@@YAXXZ", "bird::`anonymous namespace'::hatch", "bird::`anonymous-namespace'::hatch",
                     "bird::(anonymous namespace)::hatch", "bird::(anon)::hatch", "bird::A0x12345678::hatch",
                     "void __cdecl bird::`anonymous namespace'::hatch(int)", "_ZN4bird12_GLOBAL__N_15hatchEv"]:
            with self.subTest(name):
                self.assertEqual(key(name), "bird::hatch")

    def test_a_name_the_decoder_refuses_is_only_split_when_that_is_safe(self):
        self.assertEqual(key("?go@Crow@bird@@QEAAXXZ~cut"), "bird::crow::go")
        self.assertEqual(key("??1Crow@bird@@~"), "bird::crow::~crow")
        self.assertEqual(key("??4Crow@bird@@~"), "bird::crow::operator=")
        for name in ["?go@?$Box@H@bird@@~", "?go@Crow@0@@~", "??$go@H@bird@@~", "??BCrow@@~", "??_7Crow@@~", "??@0123@", "?0VCrow", "?go@Crow",
                     # a back-reference with the next name right behind it
                     "?go@Crow@0bird@@~", "??0Crow@0bird@@~", "?go@0Crow@@QEAAXXZ~cut", "??00bird@@~", "??40bird@@~", "??4Crow@0bird@@~"]:
            with self.subTest(name):
                self.assertEqual(key(name), "")

    def test_long_and_hostile_names(self):
        self.assertEqual(key("y" * 16385), "")
        self.assertEqual(key("_ZN4Crow3BoxI" + "i" * 100 + "E2goEv"), "crow::box::go")
        self.assertEqual(key("_ZN4Crow3BoxI" + "i" * 16384 + "E2goEv"), "")
        for name in ["y" * 16000 + "!", "operator<<" * 1600, "operator<_" * 1600, "f<" * 8000, " a" * 8000, "a__" + "9" * 9000,
                     "_Z" + "9" * 9000, "_ZN1a" + "D2" * 8000 + "E", "a__Q\u00b2x", "_ZN" + "1a" * 8000]:
            started = time.perf_counter()
            with self.subTest(name[:20]):
                self.assertLessEqual(len(key(name)), 16384)
                self.assertLess(time.perf_counter() - started, 0.5)


class TwinSearchAndLookupTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        self.dir = self.root / "facts"
        self.dir.mkdir()

    def test_unrelated_classes_are_not_twins(self):
        for project, cls, lam in (("crowgame", "Crow", 1), ("farmgame", "Tractor", 2)):
            names = [f"{cls}::operator new", f"{cls}::operator delete", f"{cls}::operator bool", f"<lambda_{lam}>::operator()",
                     f"{cls}lib::`anonymous namespace'::init", "Shared::operator new",
                     "Mixed::operator<<" if lam == 1 else "Mixed::operator<"]
            build(self.dir, project, [(0x1000 + i * 16, 8, n) for i, n in enumerate(names)])
        self.assertEqual([t["display"] for t in facts.find_twins(self.dir, "operator")["twins"]], ["Shared::operator new"])
        self.assertEqual([t["display"] for t in facts.find_twins(self.dir, "Shared::operator new")["twins"]], ["Shared::operator new"])
        self.assertEqual(facts.find_twins(self.dir, "init")["twins"], [])

    def test_query_length_is_limited(self):
        build(self.dir, "crowgame", [(0x1000, 8, "Crow::go")])
        self.assertEqual(facts.find_twins(self.dir, "y" * 8192)["twin_count"], 0)
        with self.assertRaises(store.StoreError) as ctx:
            facts.find_twins(self.dir, "y" * 8193)
        self.assertEqual(ctx.exception.status, 400)
        # a repeated word is still a whole word
        build(self.dir, "crowgame", [(0x1000, 8, "Crow::Crow"), (0x2000, 8, "Crow::CrowNest")])
        self.assertEqual(facts.find_twins(self.dir, "Crow::Crow", min_projects=1)["scanned_functions"], 2)
        self.assertEqual(facts.find_twins(self.dir, "CrowN", min_projects=1)["scanned_functions"], 1)

    def test_only_the_names_that_matched_are_read(self):
        # the search stops at 220 rows; the last one here has a name and an address that matched, but not together
        rows = [(0x1000, 8, "Crow::one")] + [(0x2000 + i * 16, 8, f"Crow::f{i}") for i in range(218)] + [(0x9000, 8, "Crow::two"), (0x9000, 8, "Crow::one")]
        build(self.dir, "crowgame", rows)
        found = facts.find_twins(self.dir, "Crow", min_projects=1, limit=80)
        self.assertEqual(found["scanned_functions"], 220)

    def test_folded_address(self):
        rows = [(0x1000, 8, f"Type{i:03}::Release") for i in range(300)] + [(0x1000, 8, "Type000::Release"), (0x2000, 8, "Crow::go")]
        build(self.dir, "crowgame", rows)
        got = facts.lookup_function(self.dir, "0x1000")
        self.assertEqual(got["function"]["name"], "Type000::Release")
        self.assertEqual(got["names_at_address"], 300)
        self.assertEqual(got["other_names"], [f"Type{i:03}::Release" for i in range(1, 11)])
        alone = facts.lookup_function(self.dir, "0x2000")
        self.assertEqual((alone["names_at_address"], alone["other_names"]), (1, []))
        self.assertNotIn("other_projects", alone)
        with self.assertRaises(store.StoreError) as ctx:
            facts.lookup_function(self.dir, "0x1004")
        self.assertEqual(ctx.exception.extra["inside"]["names_at_address"], 300)
        # a twin search reads the names that matched, not everything on their address
        found = facts.find_twins(self.dir, "Type007", min_projects=1)
        self.assertEqual((found["scanned_functions"], [t["display"] for t in found["twins"]]), (1, ["Type007::Release"]))
        compact = mcp_compact._facts_function(got)
        self.assertEqual((compact["names_at_address"], len(compact["other_names"])), (300, 10))
        self.assertNotIn("names_at_address", mcp_compact._facts_function(alone))
        build(self.dir, "crowgame", [(0x1000, 8, "Crow::go"), (0x1000, 8, "Crow::stop")])
        compact = mcp_compact._facts_function(facts.lookup_function(self.dir, "0x1000"))
        self.assertEqual((compact["names_at_address"], compact["other_names"]), (2, ["Crow::stop"]))

    def _three_games(self):
        build(self.dir, "crowgame", [(0x1000, 0x40, "Crow::go")])
        build(self.dir, "farmgame", [(0x1010, 0x10, "Tractor::go"), (0x9000, 4, "Tractor::stop")])
        build(self.dir, "seagame", [(0x1010, 0x10, "Fish::go")])

    def test_other_projects_are_named_when_none_was_asked_for(self):
        self._three_games()
        got = facts.lookup_function(self.dir, "0x1010")
        self.assertEqual((got["project"], got["function"]["name"]), ("farmgame", "Tractor::go"))      # as before
        self.assertEqual([(o["project"], o["name"], o["match"]) for o in got["other_projects"]],
                         [("seagame", "Fish::go", "exact"), ("crowgame", "Crow::go", "inside")])
        self.assertEqual(got["other_projects"][1]["offset"], "+0x10")
        self.assertEqual(facts.lookup_function(self.dir, "0x1010", project="  "), got)         # no project either
        for text in ("farmgame", "seagame", "crowgame", "project"):
            self.assertIn(text, got["note"])
        for reply in (facts.lookup_function(self.dir, "0x1010", project="seagame"), facts.lookup_function(self.dir, "0x9000")):
            self.assertNotIn("other_projects", reply)
            self.assertNotIn("note", reply)
        compact = mcp_compact._facts_function(got)
        self.assertEqual([o["project"] for o in compact["other_projects"]], ["seagame", "crowgame"])
        self.assertIn("seagame", compact["note"])

    def test_inside_several_projects(self):
        self._three_games()
        with self.assertRaises(store.StoreError) as ctx:
            facts.lookup_function(self.dir, "0x1014")
        self.assertEqual(ctx.exception.status, 404)
        self.assertTrue(ctx.exception.message.startswith("no function starts at 0x1014; it is inside Crow::go (0x1000, +0x14, 64 bytes)"))
        self.assertEqual(ctx.exception.extra["inside"]["project"], "crowgame")
        self.assertEqual([(o["project"], o["match"]) for o in ctx.exception.extra["other_projects"]],
                         [("farmgame", "inside"), ("seagame", "inside")])

    def test_no_page_prints_a_stored_text_as_markup(self):
        class Tags(HTMLParser):
            def __init__(self):
                super().__init__()
                self.bad = []

            def handle_starttag(self, tag, attrs):
                if tag == "odlx" or any(k.startswith("odlx") for k, _ in attrs):
                    self.bad.append(tag)

        evil = "\"'><odlx odlx=1>&lt;"
        for project in ("crowgame", "farmgame", "seagame"):
            facts.build_facts_db(
                self.dir / f"{project}.sqlite3",
                meta={"profile": project + evil, "source": "source" + evil, "credit": "credit" + evil},
                functions=[{"target_ref": "0x1000", "size": 64, "name": n, "unit": "unit" + evil, "toolchain": "tool" + evil, "source": "from" + evil,
                            "class_name": "Crow" + evil, "decorated": "deco" + evil, "tier": "tier" + evil, "params": ["int " + evil]}
                           for n in ("Crow::go<" + evil + ">", "Crow::" + evil, "Crow::stop")],
                types=[{"name": "Crow" + evil, "kind": "struct" + evil, "size": "8" + evil, "bases": ["Base" + evil], "header": "head" + evil,
                        "fields": [{"offset": "0x0" + evil, "type": "int" + evil, "name": "x" + evil}]}],
                units=[{"unit": "unit" + evil, "toolchain": "tool" + evil, "flags": ["/O2" + evil], "source_file": "file" + evil}],
                globals_=[{"target_ref": "0x5000", "name": "Crow_global" + evil, "type": "int" + evil}])
        prof = profiles.load_profile("commons")
        conn = store.connect(self.root / "odl.sqlite3")
        try:
            store.init_db(conn, prof)
            conn.commit()
        finally:
            conn.close()
        app = server.LibraryApp(self.root / "odl.sqlite3", prof, facts_path=self.dir, auth_cfg=web_auth.AuthConfig(dev_login_requested=False))
        one = "crowgame" + evil
        look = ("light", "cosy")
        pages = {
            "address": app.render_facts({"q": ["0x1000"]}, *look),
            "address, one project": app.render_facts({"q": ["0x1000"], "project": [one]}, *look),
            "inside": app.render_facts({"q": ["0x1010"]}, *look),
            "words": app.render_facts({"q": ["Crow"]}, *look),
            "unit": app.render_facts({"unit": ["unit" + evil]}, *look),
            "type": app.render_facts({"type": ["Crow" + evil]}, *look),
            "no such type": app.render_facts({"type": ["Cro" + evil]}, *look),
            "twins": app.render_facts_twins({"q": ["Crow"]}, *look),
            "type diff": app.render_facts_type_diff({"name": ["Crow" + evil]}, *look),
            "flat type diff": app.render_facts_type_diff({"name": ["Crow" + evil], "flatten": ["1"]}, *look),
            "briefing": app.render_fn("0x1000", *look)[1],
            "briefing, one project": app.render_fn("0x1000", *look, project=one)[1],
            "briefing, inside": app.render_fn("0x1010", *look)[1],
        }
        for what, page in pages.items():
            with self.subTest(what):
                text = page.decode("utf-8")
                self.assertIn("&lt;odlx", text)             # the text is there, escaped
                tags = Tags()
                tags.feed(text)
                tags.close()
                self.assertEqual(tags.bad, [])

    def test_web_page_shows_the_other_matches(self):
        self._three_games()
        build(self.dir, "farmgame", [(0x1010, 0x10, "Tractor::go"), (0x1010, 0x10, "Box<int>::go")])
        prof = profiles.load_profile("commons")
        conn = store.connect(self.root / "odl.sqlite3")
        try:
            store.init_db(conn, prof)
            conn.commit()
            app = server.LibraryApp(self.root / "odl.sqlite3", prof, facts_path=self.dir, auth_cfg=web_auth.AuthConfig(dev_login_requested=False))
            page = app.render_facts({"q": ["0x1010"]}, "light", "cosy").decode("utf-8")
            self.assertIn("Other projects also match this address", page)
            self.assertIn("/fn/0x1000?project=crowgame", page)
            self.assertIn("2 names share this address", page)
            self.assertIn("Box&lt;int&gt;::go", page)
            page = app.render_facts({"q": ["0x1014"]}, "light", "cosy").decode("utf-8")
            self.assertIn("Other projects also match this address", page)
            page = app.render_facts({"q": ["0x1010"], "project": ["seagame"]}, "light", "cosy").decode("utf-8")
            self.assertNotIn("Other projects also match", page)
            self.assertEqual(brief.brief_one(conn, self.dir, prof, "0x1010")["identity"]["name"], "Tractor::go")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
