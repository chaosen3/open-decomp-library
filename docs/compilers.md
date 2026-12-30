# Compilers and projects

[The live list](https://odl.hashemlabs.com/workers) shows which compilers are online now.

## Compilers on the server

| For | Compilers |
| --- | --- |
| Windows x64 | Visual C++ 2005, 2008, 2010, 2012, 2015, 2017 and 2019; Clang 19.1.7 |
| Windows x86 | Visual C++ 6.0 (first release, SP5, SP5 with the Processor Pack), .NET 2003, 2005, 2008, 2010, 2012, 2015, 2017 and 2019; MinGW GCC 14 |
| Linux | GCC 14 for x64 and x86; Clang 19 for x64 |
| Xbox 360 | Visual C++ 14.00 and 16.00 for Xenon |
| GameCube and Wii | CodeWarrior GC 1.2.5n, 2.4.7 and Wii 1.7; GCC 14 for PowerPC |
| Nintendo 64 | SGI IDO 5.3, 6.2 and 7.1 |
| PlayStation 1, 2 and PSP | GCC 14 for MIPS |
| Game Boy Advance and DS | `agbcc`, `old_agbcc` and GCC 14 for ARM |
| Switch | Clang 19 and GCC 14 for AArch64 |
| Dreamcast and Saturn | GCC 14 for SuperH |
| Mega Drive and Amiga | GCC 14 for 68000 |

The commercial compilers are not in this repository or in its images. A server uses the ones its owner has put in a private folder.

## Compilers on your own machine

`odl toolchains` lists what it finds. Also understood:

- `x64/clang-msvc-<version>`: Clang for 64-bit Windows, wherever LLVM is installed.
- `arm/mwccarm`: CodeWarrior for the DS.
- `x86/borland-5.02`: Borland C++ 5.02 (`bcc32`). Its licence lets one person use a copy, so no server runs it. Set `BORLAND_ROOT` to the folder that holds `BIN` and `INCLUDE`, and use `odl prove --local`.

## Instruction sets

Each has its own symptom words and patterns, in [`profiles/isa`](https://github.com/chaosen3/open-decomp-library/blob/main/profiles/isa): `x64-msvc`, `x86-msvc`, `x86-borland`, `ppc-mwcc`, `mips-ido`, `mips-gcc`, `arm-gcc`, `aarch64-gcc`, `x64-gcc`, `sh4-gcc`, `m68k-gcc`.

## Projects

The library has a page for each of these, with the rules that apply to it. They are described in [`profiles/projects`](https://github.com/chaosen3/open-decomp-library/blob/main/profiles/projects).

- **PC:** Fallout 4, Fallout: New Vegas (also the SugarBombs portboard, `wowjinxy/fnv_decomp`), Fallout 3, Oblivion, Oblivion Remastered, Skyrim Special Edition (`Mudcrab-Team/skyrim_decomp`), Spore, Neverwinter Nights 1 and 2, Saints Row IV, Cyberpunk 2077, Drug Dealer Simulator (`mauselol/DrugDealerSim1Decomp`), Dota Underlords, Jedi Outcast and Jedi Academy (`JACoders/OpenJK`), and the back end of Visual C++ 2012 (`c2.dll`)
- **Xbox 360:** Fallout: New Vegas, Grand Theft Auto IV (`OZORDI/LibertyRecomp`)
- **GameCube:** Super Smash Bros. Melee (`doldecomp/melee`), Twilight Princess (`zeldaret/tp`), The Wind Waker (`zeldaret/tww`)
- **Nintendo 64:** Paper Mario (`pmret/papermario`), Star Fox 64 (`sonicdcer/sf64`), Yoshi's Story (`decompals/yoshis-story`)
- **PlayStation:** Castlevania: Symphony of the Night (`Xeeynamo/sotn-decomp`)
- **Handhelds:** Pokémon Emerald and FireRed (`pret`), HeartGold (`pret/pokeheartgold`), Pokémon Y, The Minish Cap (`zeldaret/tmc`)
- **Switch:** Breath of the Wild (`zeldaret/botw`), Super Mario Odyssey (`MonsterDruide1/OdysseyDecomp`)
