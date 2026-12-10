rule rustc_std_1_39_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.39.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.39.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 15 instructions, picblockhash 0x6ca7bc08f5958bd3
        $b0 = { 55 89 e5 53 57 56 50 8b 45 10 8b 4d 14 31 db 8d 14 c8 8d 70 f8 c1 e1 03 89 55 f0 89 c2 0f 1f 00 }
        // 13 instructions, picblockhash 0xae19941a5c073af7
        $b1 = { ba f4 ff ff ff 89 d9 57 50 e8 ?? ?? ?? ?? 83 c4 08 89 d8 83 c4 04 5e 5f 5b 5d c3 }
        // 8 instructions, picblockhash 0x0e4f2701242384f2
        $b2 = { 89 55 c8 89 fa 8d 4d ec 53 e8 ?? ?? ?? ?? 83 c4 04 85 c0 0f 85 ?? ?? ?? ?? }
        // 7 instructions, picblockhash 0xecd5493d1d208183
        $b3 = { 0f b6 42 01 31 db 3c 5c 0f 95 c3 01 d9 3c 5c 0f 84 ?? ?? ?? ?? }
        // 7 instructions, picblockhash 0x782d3759f15a9559
        $b4 = { 0f b6 42 02 31 db 3c 5c 0f 95 c3 01 d9 3c 5c 0f 84 ?? ?? ?? ?? }
        // 6 instructions, picblockhash 0x810df419349b58a0
        $b5 = { 55 89 e5 b8 90 86 7f a1 ba 7f ff 53 bc 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_42_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.42.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.42.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 16 instructions, picblockhash 0x6818eddc1b45216c
        $b0 = { 55 89 e5 53 57 56 83 ec 20 8b 75 0c e8 ?? ?? ?? ?? 5f 8b 46 1c 6a 27 ff 76 18 ff 50 10 83 c4 08 84 c0 74 ?? }
        // 9 instructions, picblockhash 0x64686e3a1d24d137
        $b1 = { 8b 47 e8 89 45 c8 0f b6 07 88 45 e4 8b 47 ec 89 45 c4 8b 4f f8 85 c9 74 ?? }
        // 7 instructions, picblockhash 0x4c2a80d6a459a669
        $b2 = { 0f b6 4d f0 b2 04 bb 03 00 00 00 89 55 f0 8b 0c 8d e0 cd 45 00 01 f9 ff e1 }
        // 6 instructions, picblockhash 0xf71424bea3ef0359
        $b3 = { 55 89 e5 b8 ba 4d 17 6e ba a7 4e 04 9b 5d c3 }
        // 6 instructions, picblockhash 0x56ee51cd94652f04
        $b4 = { 55 89 e5 b8 58 ff 4e 42 ba 61 45 a4 46 5d c3 }
        // 6 instructions, picblockhash 0x5b6cd83da24596e6
        $b5 = { 55 89 e5 b8 ff f5 d8 65 ba b7 3a e8 01 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_43_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.43.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.43.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 133 instructions, picblockhash 0xa132ac8b2c0529b8
        $b0 = { 8b 45 b0 b9 00 00 00 00 89 c2 89 85 3c ff ff ff 8b 45 ac 85 d2 89 c3 89 85 40 ff ff ff b8 00 00 00 00 0f 45 c3 01 d3 0f 48 d9 85 d2 ba 00 00 00 00 0f 44 da 8b 55 bc 89 d1 8b 55 b8 85 c9 89 8d 5c ff ff ff 0f 95 85 60 ff ff ff 0f b6 8d 60 ff ff ff 39 c2 89 d7 89 95 38 ff ff ff 0f 9c c2 21 ca 85 c0 0f 95 c1 21 d1 85 c0 0f 94 c2 22 95 60 ff ff ff 08 d1 89 fa 89 f9 8b bd 5c ff ff ff 0f 44 d0 01 f9 39 d9 0f 4c cb 85 ff 0f 45 c2 8b 55 c8 0f 45 d9 89 d1 8b 55 c4 85 c9 89 8d 54 ff ff ff 0f 95 85 60 ff ff ff 0f b6 8d 60 ff ff ff 39 d0 89 d7 89 95 30 ff ff ff 0f 9f c2 21 ca 85 c0 0f 95 c1 21 d1 85 c0 0f 94 c2 22 95 60 ff ff ff 08 d1 89 f9 89 fa 8b bd 54 ff ff ff 0f 44 c8 01 fa 39 da 0f 4c d3 85 ff 0f 45 da 8b 55 d4 0f 45 c1 89 d1 8b 55 d0 85 c9 89 8d 50 ff ff ff 0f 95 85 60 ff ff ff 0f b6 8d 60 ff ff ff 39 d0 89 d7 89 95 2c ff ff ff 0f 9f c2 21 ca 85 c0 0f 95 c1 21 d1 85 c0 0f 94 c2 22 95 60 ff ff ff 08 d1 89 f9 89 fa 8b bd 50 ff ff ff 0f 44 c8 01 fa 39 da 0f 4c d3 85 ff 0f 45 da 8b 55 e0 0f 45 c1 89 d1 8b 55 dc 85 c9 89 8d 44 ff ff ff 89 95 34 ff ff ff 0f 95 85 60 ff ff ff 39 c2 0f b6 8d 60 ff ff ff 89 d7 0f 9c c2 21 ca 85 c0 0f 95 c1 21 d1 85 c0 0f 94 c2 22 95 60 ff ff ff 08 d1 89 f9 89 fa 8b bd 44 ff ff ff 0f 44 c8 01 fa 39 da 0f 4c d3 85 ff 0f 44 c8 0f 44 d3 85 c9 74 ?? }
        // 79 instructions, picblockhash 0xa0e5722b6c1dcaa7
        $b1 = { 8b 8d 60 ff ff ff 8b 85 40 ff ff ff bf 00 00 00 00 c7 44 24 30 00 00 00 00 29 c8 03 45 a0 89 c2 8b 85 3c ff ff ff 85 c0 89 f8 8b bd 54 ff ff ff 0f 45 c2 8b 95 38 ff ff ff 89 85 60 ff ff ff 89 45 b4 29 ca 03 55 a0 89 d0 8b 95 5c ff ff ff 85 d2 ba 00 00 00 00 0f 45 d0 89 95 48 ff ff ff 89 55 c0 8b 95 30 ff ff ff 29 ca 03 55 a0 85 ff bf 00 00 00 00 89 d0 ba 00 00 00 00 0f 45 d0 8b 85 50 ff ff ff 89 95 40 ff ff ff 89 55 cc 8b 95 2c ff ff ff 29 ca 03 55 a0 85 c0 b8 00 00 00 00 0f 44 d7 8b bd 34 ff ff ff 89 55 d8 29 cf 8b 4d a0 01 f9 8b bd 44 ff ff ff 85 ff 89 7c 24 2c 0f 44 c8 8d 85 6c ff ff ff 89 4d e4 89 4c 24 28 89 44 24 3c 8b 45 18 89 44 24 38 8b 45 14 89 44 24 34 8b 8d 50 ff ff ff 8b 85 58 ff ff ff 89 54 24 20 8b 95 48 ff ff ff c7 44 24 04 00 00 00 00 89 4c 24 24 8b 8d 54 ff ff ff 89 44 24 0c 8b 85 60 ff ff ff 89 54 24 10 89 34 24 89 4c 24 1c 8b 8d 40 ff ff ff 89 44 24 08 89 4c 24 18 8b 8d 5c ff ff ff 89 4c 24 14 e8 ?? ?? ?? ?? 85 c0 c7 45 10 ff ff ff ff 0f 85 ?? ?? ?? ?? }
        // 49 instructions, picblockhash 0xedc6f219218bcddf
        $b2 = { 8b 85 e8 fe ff ff 8b 95 ec fe ff ff 8d b5 b0 fe ff ff c7 43 1c 00 00 00 00 c7 43 20 00 00 00 00 8d 8d e0 fe ff ff c7 43 24 00 00 00 00 c7 43 18 00 00 00 00 89 03 2b 85 64 fe ff ff 89 53 04 8b 95 ac fe ff ff c7 43 30 00 00 00 00 c7 43 34 00 00 00 00 c7 43 38 00 00 00 00 c7 43 3c 00 00 00 00 89 43 08 8b 85 50 fe ff ff 89 53 2c c7 85 ac fe ff ff 00 00 00 00 89 43 0c 8b 85 60 fe ff ff 89 43 10 8b 85 88 fe ff ff 89 43 14 8b 85 a8 fe ff ff c7 85 a8 fe ff ff 00 00 00 00 89 43 28 8b 45 40 89 74 24 20 89 5c 24 1c 89 44 24 18 8b 45 3c 89 44 24 14 8b 45 38 8b 55 0c 89 44 24 10 8b 45 2c 89 44 24 0c 8b 45 28 89 44 24 08 8b 45 34 89 44 24 04 8b 45 30 89 04 24 8b 45 08 e8 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? }
        // 36 instructions, picblockhash 0xf2c2177541478c85
        $b3 = { 8d 85 b4 fe ff ff 31 db e8 ?? ?? ?? ?? 8b 8d 70 fe ff ff 01 c1 8b 85 fc fe ff ff 11 d3 31 d2 89 8d 70 fe ff ff 89 df 89 95 84 fe ff ff 89 9d 74 fe ff ff 89 85 80 fe ff ff 8b 85 f8 fe ff ff 8b 9d 80 fe ff ff 8b b5 84 fe ff ff 0f af f8 f7 e1 89 5c 24 08 89 74 24 0c 01 fa 89 04 24 89 54 24 04 e8 ?? ?? ?? ?? 8b 8d 70 fe ff ff 89 5c 24 08 8b 9d 74 fe ff ff 01 85 68 fe ff ff 89 74 24 0c 11 95 6c fe ff ff 89 0c 24 89 5c 24 04 e8 ?? ?? ?? ?? 8b bd c0 fe ff ff 89 85 70 fe ff ff e9 ?? ?? ?? ?? }
        // 34 instructions, picblockhash 0x4f610dd56867ca6a
        $b4 = { 55 89 e5 53 57 56 83 ec 40 89 cf 8b 09 8b 45 08 8d 75 d8 c7 45 b4 a0 cf 49 00 c7 45 b8 04 00 00 00 c7 45 bc 00 00 00 00 89 75 c4 c7 45 c8 03 00 00 00 89 4d d8 8b 4f 04 c7 45 dc 50 aa 41 00 8b 70 1c 89 4d e0 8b 4f 08 c7 45 e4 50 aa 41 00 89 4d e8 c7 45 ec 70 aa 41 00 8d 45 b4 8d 5d cc 50 89 55 d4 52 53 ff d6 83 c4 0c 80 7d cc 03 74 ?? }
        // 33 instructions, picblockhash 0xd639dbb024062b2b
        $b5 = { 2b 85 c4 fe ff ff 8d 9d 20 ff ff ff c7 44 24 0c 97 ec 49 00 c7 44 24 08 88 ec 49 00 c7 44 24 04 c8 00 00 00 89 1c 24 89 44 24 14 8b 85 c0 fe ff ff 89 44 24 10 e8 ?? ?? ?? ?? 8b 85 d8 fe ff ff c7 44 24 08 00 00 00 00 89 5c 24 04 89 04 24 ff 95 d4 fe ff ff 8b 95 d0 fe ff ff 8b 85 c0 fe ff ff c7 85 fc fe ff ff 01 00 00 00 c7 85 dc fe ff ff 01 00 00 00 c7 85 ec fe ff ff 00 00 00 00 89 95 f0 fe ff ff 8b 95 d4 fe ff ff 89 85 e0 fe ff ff 8b 85 c4 fe ff ff 89 95 f4 fe ff ff 8b 95 d8 fe ff ff 89 85 e4 fe ff ff 8b 85 c8 fe ff ff 89 95 f8 fe ff ff 8b 95 fc fe ff ff 89 85 e8 fe ff ff 85 d2 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_44_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.44.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.44.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 26 instructions, picblockhash 0xbfc63fa6e9a30ccb
        $b0 = { 55 89 e5 56 83 ec 18 8b 45 10 8b 4d 0c 8b 75 08 f2 0f 10 40 10 f2 0f 10 10 f2 0f 10 48 08 8b 11 8b 49 04 8d 45 e4 f2 0f 11 45 f4 f2 0f 11 4d ec f2 0f 11 55 e4 50 52 56 ff 51 20 83 c4 0c 89 f0 83 c4 18 5e 5d c3 }
        // 14 instructions, picblockhash 0x80b23656d5c8f49e
        $b1 = { 8b 4d ec 89 5d cc 01 d8 89 5d c8 89 4d d0 8b 4d e0 89 ca 29 c8 29 da 89 55 bc 01 f2 85 d2 89 55 f0 74 ?? }
        // 14 instructions, picblockhash 0x79c2b1f43fb9b85d
        $b2 = { c1 e8 0c 24 0f 0c e0 88 45 f0 89 d8 80 e3 3f c1 e8 06 80 cb 80 24 3f 0c 80 88 45 f1 88 5d f2 b8 03 00 00 00 eb ?? }
        // 11 instructions, picblockhash 0xd768d730e4b2acaf
        $b3 = { 89 d8 80 e3 3f 8d 55 f0 c1 e8 06 80 cb 80 24 1f 0c c0 88 45 f0 88 5d f1 b8 02 00 00 00 e9 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0x47f7cbc7c70234c3
        $b4 = { 89 44 24 0c 8b 4c 24 24 89 54 24 10 8d 54 24 04 e8 ?? ?? ?? ?? 8d 65 f4 5e 5f 5b 5d c3 }
        // 11 instructions, picblockhash 0x3dba91b3857a127a
        $b5 = { 55 89 e5 53 57 56 83 ec 38 8b 72 04 8b 7a 08 89 4d e8 39 fe 76 ?? }
    condition:
        3 of them
}

rule rustc_std_1_45_2_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.45.2 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.45.2"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 32 instructions, picblockhash 0x34bdb786f1ae8586
        $b0 = { 8b 7d 1c 89 7d c0 57 e8 ?? ?? ?? ?? 83 c4 04 89 c3 8d 45 d8 c7 45 d8 00 00 00 00 50 57 e8 ?? ?? ?? ?? 83 c4 08 83 7d d8 01 89 c6 83 de 00 57 e8 ?? ?? ?? ?? 83 c4 04 8d 4d c0 85 db 8d 55 bc 89 75 a0 89 45 a4 89 45 dc 89 4d bc 89 4d b8 8d 4d b8 89 55 a8 c7 45 ac 10 3d 49 00 89 4d b0 c7 45 b4 28 3d 49 00 74 ?? }
        // 27 instructions, picblockhash 0xec8273f7907e209d
        $b1 = { 55 89 e5 53 57 56 8b 45 08 8b 75 10 8b 38 89 f2 89 f9 e8 ?? ?? ?? ?? 8b 5f 08 8b 07 01 d8 56 ff 75 0c 50 e8 ?? ?? ?? ?? 83 c4 0c 01 f3 31 c0 89 5f 08 5e 5f 5b 5d c3 }
        // 18 instructions, picblockhash 0xfcf657ce03abe59e
        $b2 = { 8a 30 31 f6 40 89 45 ec 88 75 f0 80 e6 7f 0f b6 fe ba 00 00 00 00 0f a5 fe d3 e7 f6 c1 20 0f 45 f7 0f 45 fa 83 c1 07 09 f3 09 7d e4 80 7d f0 00 78 ?? }
        // 18 instructions, picblockhash 0xf9e5ece43ee7c35b
        $b3 = { 89 f9 89 da e8 ?? ?? ?? ?? 89 75 e4 8b 77 08 8b 07 01 f0 53 ff 75 08 50 e8 ?? ?? ?? ?? 83 c4 0c 8b 45 e4 01 de 89 77 08 89 58 04 c7 00 00 00 00 00 eb ?? }
        // 18 instructions, picblockhash 0x9dca783715a39677
        $b4 = { 8a 23 31 ff 43 89 5d ec 88 65 f0 80 e4 7f 0f b6 d4 b8 00 00 00 00 0f a5 d7 d3 e2 f6 c1 20 0f 45 fa 0f 45 d0 83 c1 07 09 fe 09 55 e8 80 7d f0 00 78 ?? }
        // 17 instructions, picblockhash 0xb5386e317e9c5c3d
        $b5 = { 66 0f 6e 6f fc 66 0f 6e 37 83 c7 08 83 c3 f8 66 0f db e9 66 0f db f1 66 0f 74 eb 66 0f 74 f3 66 0f 60 e8 66 0f 61 e8 66 0f db ec 66 0f fe c5 66 0f 60 f0 66 0f 61 f0 66 0f db f4 66 0f fe d6 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_47_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.47.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.47.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 21 instructions, picblockhash 0x24db438b93f0e710
        $b0 = { 8b 4c c6 10 89 5d c8 8b 5c c6 14 8b 7d d0 89 55 cc 31 d2 89 4d e0 89 ce 8b 4d d4 89 5d e8 31 fb 31 ce 09 de 0f 95 c2 3b 4d e0 b9 ff ff ff ff 1b 7d e8 0f 42 d1 40 83 fa ff 74 ?? }
        // 20 instructions, picblockhash 0x06938ae20f0cfa0e
        $b1 = { 8a 30 89 75 ec 31 f6 40 89 45 e8 88 75 f3 80 e6 7f 0f b6 fe ba 00 00 00 00 0f a5 fe d3 e7 f6 c1 20 0f 45 f7 0f 45 fa 83 c1 07 09 f3 8b 75 ec 09 fe 80 7d f3 00 78 ?? }
        // 18 instructions, picblockhash 0x030c62a071eeb230
        $b2 = { 8a 30 31 ff 40 89 45 e8 88 75 ec 80 e6 7f 0f b6 f6 ba 00 00 00 00 0f a5 f7 d3 e6 f6 c1 20 0f 45 fe 0f 45 f2 83 c1 07 09 fb 09 75 e4 80 7d ec 00 78 ?? }
        // 17 instructions, picblockhash 0x91449cb7ebf631dc
        $b3 = { e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? 90 90 90 e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? 66 90 66 90 e9 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0xd71b91a7f038cf6a
        $b4 = { 8b 55 10 8b 4d 14 31 c0 81 f2 54 53 55 52 81 f1 00 5a 4f 4d 09 d1 b9 01 00 00 00 0f 94 c0 01 75 e0 01 c0 09 5d ec 0f 45 c8 89 4d ec eb ?? }
        // 12 instructions, picblockhash 0xbf10e549089c9c6b
        $b5 = { 55 89 e5 53 57 56 83 e4 f8 81 ec a0 00 00 00 8b 41 08 8b 39 89 ce 85 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_48_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.48.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.48.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 14 instructions, picblockhash 0xf5dce7cc4f13ab4b
        $b0 = { 55 89 e5 53 57 56 83 ec 08 89 ce 8b 5d 0c 8b 4a 08 8b 42 04 89 d7 01 d9 39 c1 76 ?? }
        // 10 instructions, picblockhash 0xc761e83b05870a26
        $b1 = { 55 89 e5 53 57 56 31 c0 80 79 1c 00 e8 ?? ?? ?? ?? 5f 75 ?? }
        // 10 instructions, picblockhash 0x7e04b2b33a0d3e6d
        $b2 = { 6a 00 6a ff 56 53 ff d2 8b 45 cc 0f b6 48 04 84 c9 0f b6 4d d0 0f 85 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0xf9db5899e76a0ec6
        $b3 = { 8b 4d ec 0f b6 45 f0 8b 75 e4 89 4d cc 88 45 d0 31 c0 8b 11 f0 0f b1 56 28 74 ?? }
        // 9 instructions, picblockhash 0xc85c164dd6d0b9f5
        $b4 = { 89 d8 89 f9 83 c0 01 a3 ?? ?? ?? ?? 89 d8 83 d1 00 09 f8 89 0d ?? ?? ?? ?? 0f 84 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0xb7612cc95c0b7a8a
        $b5 = { 89 c1 e8 ?? ?? ?? ?? 89 c2 89 45 e8 31 c9 b8 02 00 00 00 f0 0f b1 4a 18 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_49_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.49.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.49.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 20 instructions, picblockhash 0x96ad38af49659445
        $b0 = { 55 89 e5 83 ec 18 8b 45 0c 8b 4d 08 f2 0f 10 40 10 f2 0f 10 10 f2 0f 10 48 08 8b 11 8b 49 04 8d 45 e8 f2 0f 11 45 f8 f2 0f 11 4d f0 f2 0f 11 55 e8 50 52 ff 51 28 83 c4 20 5d c3 }
        // 16 instructions, picblockhash 0x8fd2e07452c32963
        $b1 = { 55 89 e5 56 8b 45 0c 8b 75 08 8b 48 04 ff 75 14 ff 75 10 ff 30 56 ff 51 14 83 c4 10 89 f0 5e 5d c3 }
        // 11 instructions, picblockhash 0xc42b21633128429a
        $b2 = { 0f a4 d1 08 c1 e2 08 0f b6 c3 09 d0 89 ca 83 c4 18 5e 5f 5b 5d c3 }
        // 11 instructions, picblockhash 0x06b42a911d2670c9
        $b3 = { 0f a4 fe 08 c1 e7 08 0f b6 c3 09 f8 89 f2 83 c4 28 5e 5f 5b 5d c3 }
        // 11 instructions, picblockhash 0x0776c9907c10103c
        $b4 = { 55 89 e5 8b 45 08 8b 48 04 ff 75 10 ff 75 0c ff 30 ff 51 20 83 c4 0c 5d c3 }
        // 10 instructions, picblockhash 0x57a496beefef97de
        $b5 = { b9 0e 00 00 00 ba 6c 2d 4d 00 6a 1c e8 ?? ?? ?? ?? 83 c4 04 89 d1 89 c3 0f a4 c2 18 c1 e9 08 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_50_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.50.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.50.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 14 instructions, picblockhash 0x360d3ebbffc115a7
        $b0 = { 55 89 e5 b9 c0 a3 4d 00 ba 08 00 00 00 6a 14 68 0b a4 4d 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 c0 ae 45 00 0f 45 c2 a3 ?? ?? ?? ?? 5d c3 }
        // 14 instructions, picblockhash 0x60a4b953f991d2a6
        $b1 = { 55 89 e5 b9 c0 a3 4d 00 ba 08 00 00 00 6a 17 68 f4 a3 4d 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 80 ae 45 00 0f 45 c2 a3 ?? ?? ?? ?? 5d c3 }
        // 14 instructions, picblockhash 0x9aa5762506930cc0
        $b2 = { 55 89 e5 b9 ac a6 4d 00 ba 05 00 00 00 6a 13 68 d4 a6 4d 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 40 b4 45 00 0f 45 c2 a3 ?? ?? ?? ?? 5d c3 }
        // 14 instructions, picblockhash 0x61797a792f9691cf
        $b3 = { 55 89 e5 b9 44 a6 4d 00 ba 1c 00 00 00 6a 0d 68 60 a6 4d 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 60 b3 45 00 0f 45 c2 a3 ?? ?? ?? ?? 5d c3 }
        // 14 instructions, picblockhash 0xa3de597813b81676
        $b4 = { 55 89 e5 b9 44 a6 4d 00 ba 1c 00 00 00 6a 13 68 6d a6 4d 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 b0 b3 45 00 0f 45 c2 a3 ?? ?? ?? ?? 5d c3 }
        // 14 instructions, picblockhash 0x8b7719a6fde0dafb
        $b5 = { 55 89 e5 b9 ac a6 4d 00 ba 05 00 00 00 6a 12 68 b1 a6 4d 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 f0 b3 45 00 0f 45 c2 a3 ?? ?? ?? ?? 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_51_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.51.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.51.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 37 instructions, picblockhash 0x93f8af57a04c4993
        $b0 = { 8a 44 24 01 8b 4d 0c c7 44 24 24 00 00 00 00 c6 44 24 02 00 89 4c 24 3c c7 44 24 40 00 00 00 00 84 c0 88 44 24 4c 8d 44 24 01 8d 4c 24 14 89 44 24 28 8d 44 24 24 89 4c 24 44 c7 44 24 48 c8 4c 4d 00 0f 95 44 24 03 89 44 24 2c 8d 44 24 03 89 44 24 30 8d 44 24 02 89 44 24 34 8d 44 24 3c 89 44 24 38 e8 ?? ?? ?? ?? 89 44 24 10 e8 ?? ?? ?? ?? 89 44 24 0c 68 d0 02 00 00 6a 00 8d b4 24 78 01 00 00 56 e8 ?? ?? ?? ?? 83 c4 0c 56 e8 ?? ?? ?? ?? 8b 0d ?? ?? ?? ?? 85 c9 0f 84 ?? ?? ?? ?? }
        // 21 instructions, picblockhash 0xa2384e1a20b53a00
        $b1 = { 8b 4c c6 08 89 5d c8 8b 5c c6 0c 8b 7d d0 89 55 cc 31 d2 89 4d e0 89 ce 8b 4d d4 89 5d e8 31 fb 31 ce 09 de 0f 95 c2 3b 4d e0 b9 ff ff ff ff 1b 7d e8 0f 42 d1 40 83 fa ff 74 ?? }
        // 16 instructions, picblockhash 0xcb3d6354d945901f
        $b2 = { ff 75 18 6a 00 8b 75 1c 56 e8 ?? ?? ?? ?? 83 c4 0c 6a 00 6a 02 56 e8 ?? ?? ?? ?? 83 c4 0c ff 75 e0 56 e8 ?? ?? ?? ?? 83 c4 08 b8 07 00 00 00 }
        // 15 instructions, picblockhash 0xf4bed16558ee564d
        $b3 = { 31 db 83 ff 09 b8 0a 00 00 00 0f 97 c3 83 ff 0a 8d 7f 01 0f 43 f8 68 e8 40 51 00 e8 ?? ?? ?? ?? 8b 35 ?? ?? ?? ?? 89 1d ?? ?? ?? ?? 68 e8 40 51 00 e8 ?? ?? ?? ?? 85 f6 74 ?? }
        // 9 instructions, picblockhash 0xf51a7c60e0407a36
        $b4 = { f2 0f 10 43 10 3b 4c 24 04 8d 7e 18 f2 0f 11 46 10 f2 0f 10 03 f2 0f 10 4b 08 f2 0f 11 4e 08 f2 0f 11 06 0f 83 ?? ?? ?? ?? }
        // 7 instructions, picblockhash 0xb0ece88cf8e78e14
        $b5 = { 0f b7 86 d6 04 00 00 bb 10 00 00 00 89 75 ec 89 4d dc 89 45 d8 8d 14 c5 00 00 00 00 b8 ff ff ff ff }
    condition:
        3 of them
}

rule rustc_std_1_52_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.52.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.52.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 19 instructions, picblockhash 0x45e22532e8d02ead
        $b0 = { 88 c4 31 d2 bb 00 00 00 00 80 e4 7f 0f b6 f4 0f a5 f2 d3 e6 f6 c1 20 0f 45 d6 0f 45 f3 8b 5d c4 83 c1 07 09 d7 8b 55 f0 09 f3 8b 75 e8 84 c0 8d 76 ff 79 ?? }
        // 17 instructions, picblockhash 0x1c67797c90795086
        $b1 = { c1 ea 12 be 04 00 00 00 80 ca f0 88 55 f4 89 ca c1 ea 0c 80 e2 3f 80 ca 80 88 55 f5 89 ca 80 e1 3f c1 ea 06 80 c9 80 80 e2 3f 80 ca 80 88 55 f6 88 4d f7 }
        // 16 instructions, picblockhash 0xc38c38926e56e45f
        $b2 = { 31 db 83 ff 09 8d 47 01 b9 0a 00 00 00 0f 97 c3 83 ff 0a 0f 43 c1 89 45 dc 68 e8 10 51 00 e8 ?? ?? ?? ?? 8b 35 ?? ?? ?? ?? 89 1d ?? ?? ?? ?? 68 e8 10 51 00 e8 ?? ?? ?? ?? 85 f6 74 ?? }
        // 15 instructions, picblockhash 0x140cde05f8d69b81
        $b3 = { 85 c0 b9 ff ff ff ff ba 01 00 00 00 0f 49 c8 85 c9 0f 4e d1 89 f1 83 c6 08 2b 4d f0 39 c1 0f 4e c8 c1 e9 03 0f af ca 8d 1c cd f8 ff ff ff eb ?? }
        // 15 instructions, picblockhash 0x81b0e7ea2620d4a7
        $b4 = { 55 89 e5 53 57 56 83 ec 0c 8b 7d 08 ff 75 10 ff 75 0c ff 37 e8 ?? ?? ?? ?? 83 c4 0c 88 c5 3c 03 74 ?? }
        // 15 instructions, picblockhash 0x6dbf2080a877a049
        $b5 = { 8b 45 e8 8b 55 d0 8b 4d f0 0f b7 f6 8d 7a 02 83 c0 fe 89 39 89 41 04 0f b6 4a 01 89 ca 83 e2 7f c1 e2 07 09 d6 84 c9 0f 88 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_53_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.53.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.53.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 32 instructions, picblockhash 0x3f5b76c3a98adde3
        $b0 = { c6 45 f3 00 c6 45 f2 00 8b 4e 08 8b 7e 0c 8b 5e 10 89 4d e0 8d 4d f3 89 4d a8 89 45 ac 8d 45 f2 31 c9 89 45 b0 8b 45 e0 89 45 b4 89 7d b8 89 5d bc 8b 5a 08 8d 7d e4 8d 55 e8 89 7d c0 8d 7d a8 89 7d d0 c7 45 d4 d8 e1 4c 00 83 eb 01 0f 42 d9 8d 4d dc 89 5d dc 8d 5d d0 89 5d e8 e8 ?? ?? ?? ?? 80 7d f2 00 74 ?? }
        // 22 instructions, picblockhash 0xa1795521e7f0b982
        $b1 = { 8b 4d e8 89 d8 c1 eb 04 83 45 ec 03 c1 e0 0a 81 e3 00 3f 00 00 25 00 00 3f 00 83 e1 3f c1 e1 18 09 c8 8b 0e 09 c3 8b 45 f0 8d 84 18 f0 80 80 80 89 04 11 8b 56 08 8b 46 04 83 c2 04 29 d0 89 56 08 39 f8 72 ?? }
        // 19 instructions, picblockhash 0x1bb6ca7da3ebecbe
        $b2 = { 55 89 e5 57 56 83 ec 1c f2 0f 10 41 10 f2 0f 10 11 f2 0f 10 49 08 f2 0f 11 45 ec f2 0f 11 4d e4 f2 0f 11 55 dc 8d 45 dc 8d 4d f4 50 51 e8 ?? ?? ?? ?? 83 c4 08 3c 03 75 ?? }
        // 17 instructions, picblockhash 0xe272c9052aee9b28
        $b3 = { 8b 46 10 89 45 e8 8b 45 e4 c7 45 ec 00 00 00 00 8b 50 08 c7 45 b0 04 00 00 00 c7 45 d0 02 00 00 00 8d 4d e8 89 5c 24 04 89 3c 24 c7 44 24 10 00 00 00 00 c7 44 24 08 00 00 00 00 e8 ?? ?? ?? ?? 8b 4e 0c 88 01 8b 45 e8 ff 40 04 }
        // 15 instructions, picblockhash 0x1dc07f713f33d490
        $b4 = { 55 89 e5 53 57 56 8b 45 08 8b 7d 10 8b 5d 0c 8b 00 8b 30 8b 46 04 8b 56 08 29 d0 39 f8 72 ?? }
        // 15 instructions, picblockhash 0x3e0c229d45704e19
        $b5 = { 55 89 e5 53 57 56 83 ec 0c 89 55 ec 8b 51 08 8b 7d 08 8b 01 89 ce b9 00 00 00 00 c7 45 f0 00 00 00 00 83 fa 03 72 ?? }
    condition:
        3 of them
}

rule rustc_std_1_55_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.55.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.55.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 20 instructions, picblockhash 0x887d655a2855f6dd
        $b0 = { 55 89 e5 83 ec 24 8d 45 dc c7 45 dc f8 02 4d 00 c7 45 e0 01 00 00 00 c7 45 e4 00 00 00 00 c7 45 ec 60 d1 4c 00 c7 45 f0 00 00 00 00 8d 4d fc 50 51 e8 ?? ?? ?? ?? 83 c4 08 8d 4d f4 89 55 f8 89 45 f4 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 }
        // 14 instructions, picblockhash 0x942cbc19583710ba
        $b1 = { 55 89 e5 53 57 56 83 ec 24 89 ce e8 ?? ?? ?? ?? 59 b3 01 8b 7e 04 8b 56 08 39 fa 0f 83 ?? ?? ?? ?? }
        // 13 instructions, picblockhash 0x0af9256180219e0c
        $b2 = { 55 89 e5 53 57 56 83 ec 28 89 ce e8 ?? ?? ?? ?? 59 8b 46 04 8b 5e 08 39 c3 0f 83 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0x1c015fd09628ddc0
        $b3 = { 8b 4e 14 c7 45 d8 00 00 00 00 89 45 dc c7 45 e0 00 00 00 00 8d 55 d8 89 4d e4 8d 4d e8 e8 ?? ?? ?? ?? 8b 45 ec 85 c0 74 ?? }
        // 11 instructions, picblockhash 0x64e088bdb8dffe5f
        $b4 = { 8b 0e c7 41 18 00 00 00 00 89 41 1c c7 41 20 00 04 00 00 c7 41 24 00 00 00 00 c6 41 28 00 51 e8 ?? ?? ?? ?? 5e 5d c3 }
        // 11 instructions, picblockhash 0xe3be464913ad2ae9
        $b5 = { 55 89 e5 53 57 56 83 ec 1c 8b 41 08 8b 39 89 ce 85 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_56_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.56.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.56.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 23 instructions, picblockhash 0x5f4affaa7a2fa157
        $b0 = { 89 4d e0 8b 4d e8 31 db 8b 74 c1 08 8b 7c c1 0c 8b 4d e4 89 75 d8 89 7d d4 31 d7 31 ce 09 fe 89 d6 0f 95 c3 3b 4d d8 89 d1 1b 4d d4 b9 ff ff ff ff 0f 42 d9 8b 4d e0 40 83 c1 98 83 fb 01 74 ?? }
        // 10 instructions, picblockhash 0x898c396d9eb78cf3
        $b1 = { 89 c6 6a 00 ff 77 04 e8 ?? ?? ?? ?? 8b 07 b3 01 56 ff d0 83 c4 04 eb ?? }
        // 9 instructions, picblockhash 0x8d98c29cf6a7a989
        $b2 = { 89 c6 6a 00 ff 77 04 e8 ?? ?? ?? ?? 8b 07 56 ff d0 83 c4 04 eb ?? }
        // 9 instructions, picblockhash 0x500412b7698f44d1
        $b3 = { 55 89 e5 57 56 83 ec 10 89 ce 8b 09 81 f9 ff ff ff 7f 73 ?? }
        // 8 instructions, picblockhash 0x3bcf3c213f25e80f
        $b4 = { 55 89 e5 57 56 8b 01 89 ce 85 c0 74 ?? }
        // 8 instructions, picblockhash 0x8871135e6eeb76b1
        $b5 = { 89 c1 e8 ?? ?? ?? ?? 89 c6 83 c0 10 8b 4e 10 85 c9 0f 44 c1 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_59_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.59.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.59.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 34 instructions, picblockhash 0x971b79d7d8fc0655
        $b0 = { 55 89 e5 53 57 56 83 ec 3c 89 cf 8b 09 8b 45 08 c7 45 b8 d0 0d 4c 00 c7 45 bc 04 00 00 00 c7 45 c0 00 00 00 00 8b 77 04 8b 5f 08 89 4d dc c7 45 e0 f0 07 46 00 89 75 e4 8d 75 dc c7 45 e8 f0 07 46 00 89 5d ec c7 45 f0 10 08 46 00 89 75 c8 8b 70 24 c7 45 cc 03 00 00 00 8d 45 b8 50 89 55 d8 52 ff d6 83 c4 08 3c 04 89 55 d4 89 45 d0 74 ?? }
        // 31 instructions, picblockhash 0x7978a0bf611bee6b
        $b1 = { 8b 4d f0 8b 45 ec 31 d2 89 01 8b 45 e4 f7 d8 89 41 04 8b 4d e8 8b 45 08 c7 41 34 00 00 00 00 c7 41 30 00 00 00 00 c7 41 3c 00 00 00 00 c7 41 38 00 00 00 00 c7 41 0c 00 00 00 00 c7 41 08 1f 00 00 00 89 41 10 8b 45 0c 89 41 14 8b 45 cc 89 41 1c 8b 45 c4 89 41 18 8b 45 c8 89 41 24 8b 45 dc 89 41 20 8b 45 d8 89 71 28 89 41 2c 31 c0 e9 ?? ?? ?? ?? }
        // 25 instructions, picblockhash 0xc40bf5462744c319
        $b2 = { 68 e8 f0 4f 00 e8 ?? ?? ?? ?? 8d 45 d0 c7 45 dc dc f2 4b 00 c7 45 e0 01 00 00 00 88 5d d0 c7 45 e4 00 00 00 00 89 45 b8 8d 45 b8 c7 45 bc 70 4d 44 00 89 45 ec c7 45 f0 01 00 00 00 8d 45 dc 50 ff 75 d8 ff d6 83 c4 08 89 c3 89 d6 68 e8 f0 4f 00 e8 ?? ?? ?? ?? 80 fb 04 89 75 e0 89 5d dc 74 ?? }
        // 25 instructions, picblockhash 0x8b6399aac0dc46a6
        $b3 = { 55 89 e5 53 57 56 83 e4 f8 81 ec c0 00 00 00 0f 28 05 ?? ?? ?? ?? 8b 45 08 89 cf c7 84 24 84 00 00 00 00 00 00 00 66 c7 84 24 88 00 00 00 00 00 c7 44 24 68 00 00 00 00 c7 44 24 6c 00 00 00 00 0f 11 44 24 74 c6 84 24 84 00 00 00 01 8d 5c 24 18 8d 74 24 68 89 d9 56 50 e8 ?? ?? ?? ?? 83 c4 08 83 7c 24 18 01 75 ?? }
        // 21 instructions, picblockhash 0x19f8296f3e9e8d74
        $b4 = { 8b 57 10 f2 0f 10 07 f2 0f 10 4f 08 c6 07 00 89 4f 0c 89 f9 89 47 10 89 55 dc 31 d2 80 7d ec 00 f2 0f 11 4d d4 f2 0f 11 45 cc 0f 95 c2 e8 ?? ?? ?? ?? f2 0f 10 45 cc f2 0f 10 4d d4 8b 4d dc f2 0f 11 07 f2 0f 11 4f 08 89 4f 10 e9 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x0cb23b75f5c7e15a
        $b5 = { f2 0f 10 06 8b 56 10 f2 0f 10 4e 08 c6 06 00 89 4e 0c 89 f1 89 46 10 89 55 e0 f2 0f 11 4d d8 f2 0f 11 45 d0 e8 ?? ?? ?? ?? f2 0f 10 45 d0 f2 0f 10 4d d8 89 c3 3c 02 8b 45 e0 f2 0f 11 06 f2 0f 11 4e 08 89 46 10 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_60_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.60.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.60.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 34 instructions, picblockhash 0x685ab0529a73ae7c
        $b0 = { 55 89 e5 53 57 56 83 ec 38 89 cf 8b 09 8b 45 08 8d 5d dc c7 45 bc 1c 10 4c 00 c7 45 c0 04 00 00 00 c7 45 c4 00 00 00 00 89 d6 89 5d cc c7 45 d0 03 00 00 00 89 4d dc 8b 4f 04 c7 45 e0 e0 11 46 00 8b 58 24 89 4d e4 8b 4f 08 c7 45 e8 e0 11 46 00 89 4d ec c7 45 f0 00 12 46 00 8d 45 bc 50 52 ff d3 83 c4 08 3c 04 89 55 d8 89 45 d4 74 ?? }
        // 25 instructions, picblockhash 0x0c53e9c2f9970f13
        $b1 = { 0f b6 55 f3 0f b7 45 f1 8b 5d ed c1 e2 10 09 d0 31 d2 0f a4 d8 08 c1 e3 08 80 f9 04 0f b6 c9 89 4d dc b9 02 00 00 00 0f 45 d3 bb 6c fd 4b 00 0f 45 4d dc 0f 45 d8 89 5d c8 0f b6 c1 09 d0 89 45 c4 8d 45 c4 50 e8 ?? ?? ?? ?? 83 c4 04 eb ?? }
        // 25 instructions, picblockhash 0xcdbf684e5f3faa2d
        $b2 = { 55 89 e5 53 57 56 83 e4 f8 81 ec c0 00 00 00 0f 28 05 ?? ?? ?? ?? 8b 45 08 89 cf c7 84 24 84 00 00 00 00 00 00 00 66 c7 84 24 88 00 00 00 00 00 c7 44 24 68 00 00 00 00 c7 44 24 6c 00 00 00 00 0f 11 44 24 74 c6 84 24 84 00 00 00 01 8d 5c 24 18 8d 74 24 68 89 d9 56 50 e8 ?? ?? ?? ?? 83 c4 08 83 7c 24 18 00 74 ?? }
        // 25 instructions, picblockhash 0x2d684ad4837fa7c9
        $b3 = { 8d 7d dc 68 f0 f0 4f 00 e8 ?? ?? ?? ?? 8d 45 d4 c7 45 dc 00 ee 4b 00 c7 45 e0 01 00 00 00 c6 45 d4 00 c7 45 e4 00 00 00 00 89 45 bc 8d 45 bc c7 45 c0 30 53 44 00 89 45 ec c7 45 f0 01 00 00 00 57 56 ff d3 83 c4 08 89 c3 89 d6 68 f0 f0 4f 00 e8 ?? ?? ?? ?? 80 fb 04 89 75 e0 89 5d dc 74 ?? }
        // 25 instructions, picblockhash 0xa6f2f4e98850f5db
        $b4 = { 68 f0 f0 4f 00 e8 ?? ?? ?? ?? 8d 45 d4 c7 45 dc 00 ee 4b 00 c7 45 e0 01 00 00 00 c6 45 d4 01 c7 45 e4 00 00 00 00 89 45 bc 8d 45 bc c7 45 c0 30 53 44 00 89 45 ec c7 45 f0 01 00 00 00 8d 7d dc 57 56 ff d3 83 c4 08 89 c3 89 d6 68 f0 f0 4f 00 e8 ?? ?? ?? ?? 80 fb 04 89 75 e0 89 5d dc 0f 84 ?? ?? ?? ?? }
        // 25 instructions, picblockhash 0xf289a0c90143195b
        $b5 = { 0f b6 55 f3 0f b7 45 f1 8b 5d ed 0f b6 f9 c1 e2 10 09 d0 31 d2 0f a4 d8 08 c1 e3 08 80 f9 04 b9 02 00 00 00 0f 45 d3 bb 6c fd 4b 00 0f 45 cf 0f 45 d8 0f b6 c1 09 d0 89 5d cc 89 45 c8 8d 45 c8 50 e8 ?? ?? ?? ?? 83 c4 04 f0 ff 0e 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_61_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.61.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.61.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 17 instructions, picblockhash 0xbd0418b7b6e7fa69
        $b0 = { 89 ce 8b 49 04 bf 04 00 00 00 8d 04 09 39 d0 0f 47 d0 83 fa 05 0f 43 fa ba 08 00 00 00 31 db 89 f8 f7 e2 0f 91 c3 89 c2 c1 e3 02 85 c9 74 ?? }
        // 17 instructions, picblockhash 0x94cd1254ffa27211
        $b1 = { 89 ce 8b 49 04 bf 04 00 00 00 8d 04 09 39 d0 0f 47 d0 83 fa 05 0f 43 fa ba 0c 00 00 00 31 db 89 f8 f7 e2 0f 91 c3 89 c2 c1 e3 02 85 c9 74 ?? }
        // 17 instructions, picblockhash 0x997eadc842d82759
        $b2 = { 89 ce 8b 49 04 bf 04 00 00 00 8d 04 09 39 d0 0f 47 d0 83 fa 05 0f 43 fa ba 20 00 00 00 31 db 89 f8 f7 e2 0f 91 c3 89 c2 c1 e3 02 85 c9 74 ?? }
        // 16 instructions, picblockhash 0xf5591d18da52cc4f
        $b3 = { 89 cf 8b 49 04 ba 04 00 00 00 8d 04 09 39 f0 0f 47 f0 83 fe 05 0f 42 f2 31 db 89 f0 f7 e2 0f 91 c3 89 c2 c1 e3 02 85 c9 74 ?? }
        // 11 instructions, picblockhash 0x11f3e7f679fe75f3
        $b4 = { c7 46 28 00 00 00 00 c7 46 24 00 00 00 00 66 c7 46 2c 00 00 c7 46 18 00 00 00 00 89 46 1c c7 46 20 00 04 00 00 56 e8 ?? ?? ?? ?? 5e 5d c3 }
        // 9 instructions, picblockhash 0xdd180856eaded9b0
        $b5 = { 89 d8 89 f1 83 c0 01 a3 ?? ?? ?? ?? 89 d8 83 d1 00 09 f0 89 0d ?? ?? ?? ?? 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_64_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.64.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.64.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 10 instructions, picblockhash 0x5b8cdb3703aeeab2
        $b0 = { 0f 57 c0 89 e0 0f 29 04 24 6a 02 6a 10 50 6a 00 e8 ?? ?? ?? ?? 85 c0 74 ?? }
        // 7 instructions, picblockhash 0x7da2d1a63f20760c
        $b1 = { 55 89 e5 56 68 04 7c 4c 00 e8 ?? ?? ?? ?? 85 c0 74 ?? }
        // 7 instructions, picblockhash 0x18585666c17be1d0
        $b2 = { c7 45 f0 00 00 00 00 c6 45 f4 00 e8 ?? ?? ?? ?? 89 c6 8b 40 10 85 c0 74 ?? }
        // 7 instructions, picblockhash 0x5e5f38eb6635da72
        $b3 = { 89 4d f0 c6 40 08 01 b0 01 8b 7d f0 86 47 18 3c ff 75 ?? }
        // 7 instructions, picblockhash 0x84c3486b4722c0f9
        $b4 = { 68 d7 7b 4c 00 50 e8 ?? ?? ?? ?? 85 c0 b9 70 d3 45 00 0f 45 c8 89 0d ?? ?? ?? ?? }
        // 6 instructions, picblockhash 0x9f3f4fe7dbe6441d
        $b5 = { 55 89 e5 b8 50 90 37 27 ba c3 88 6a 75 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_65_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.65.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.65.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 34 instructions, picblockhash 0xcaed2ac457319434
        $b0 = { 8b 7d 1c 89 7d c0 57 e8 ?? ?? ?? ?? 83 c4 04 89 c6 c7 45 c8 00 00 00 00 8d 45 c8 50 57 e8 ?? ?? ?? ?? 83 c4 08 83 7d c8 01 89 c3 83 db 00 57 e8 ?? ?? ?? ?? 83 c4 04 8d 4d c0 85 f6 8d 55 bc 89 5d a0 89 45 a4 89 5d d4 89 45 d8 89 4d bc 89 4d b8 89 c1 8d 4d b8 89 55 a8 c7 45 ac b0 73 4c 00 89 4d b0 c7 45 b4 c8 73 4c 00 0f 84 ?? ?? ?? ?? }
        // 33 instructions, picblockhash 0x766fb23b46dc8d59
        $b1 = { 55 89 e5 53 57 56 83 ec 3c 8b 01 8b 5d 08 89 d6 89 cf c7 45 b8 08 56 4c 00 c7 45 bc 04 00 00 00 c7 45 c0 00 00 00 00 89 45 d0 8b 41 04 c7 45 d4 80 7f 41 00 89 45 d8 8b 41 08 c7 45 dc 80 7f 41 00 89 45 e0 8d 45 d0 c7 45 e4 40 7f 41 00 89 45 c8 c7 45 cc 03 00 00 00 8d 45 b8 8d 4d e8 50 52 51 ff d3 83 c4 0c 80 7d e8 03 75 ?? }
        // 26 instructions, picblockhash 0x25f513c3fbe3d203
        $b2 = { 8d 45 ac c7 45 ec 00 00 00 00 c7 45 ac 28 53 4c 00 c7 45 b0 01 00 00 00 c7 45 b4 00 00 00 00 c7 45 bc 30 25 4c 00 c7 45 c4 e8 35 4c 00 c7 45 c8 02 00 00 00 c6 45 f0 00 c7 45 c0 00 00 00 00 c7 45 cc 00 00 00 00 89 45 e4 8d 45 e4 c7 45 e8 80 78 49 00 89 45 d4 c7 45 d8 01 00 00 00 8d 45 c4 8d 75 dc 8d 4d ec 50 51 56 e8 ?? ?? ?? ?? 83 c4 0c 80 7d dc 04 74 ?? }
        // 23 instructions, picblockhash 0x4ae4583aefd503fe
        $b3 = { 68 d0 80 50 00 e8 ?? ?? ?? ?? 8d 45 f3 c7 45 d0 28 3e 4c 00 c7 45 d4 01 00 00 00 c6 45 f3 01 c7 45 d8 00 00 00 00 89 45 b8 8d 45 b8 c7 45 bc 20 c0 44 00 89 45 e0 c7 45 e4 01 00 00 00 8d 45 d0 50 56 8d 45 e8 50 ff d3 83 c4 0c 68 d0 80 50 00 e8 ?? ?? ?? ?? 80 7d e8 03 0f 85 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0x6c0f0a0ea4548c86
        $b4 = { 68 d0 80 50 00 e8 ?? ?? ?? ?? 8d 45 f3 c7 45 d0 28 3e 4c 00 c7 45 d4 01 00 00 00 c6 45 f3 00 c7 45 d8 00 00 00 00 89 45 b8 8d 45 b8 c7 45 bc 20 c0 44 00 89 45 e0 c7 45 e4 01 00 00 00 8d 45 d0 50 56 8d 45 e8 50 ff d3 83 c4 0c 68 d0 80 50 00 e8 ?? ?? ?? ?? 80 7d e8 03 75 ?? }
        // 19 instructions, picblockhash 0x836358ef91be0a44
        $b5 = { 8a 3e 46 89 75 e0 31 f6 88 7d f3 80 e7 7f 0f b6 ff bb 00 00 00 00 0f a5 fe d3 e7 f6 c1 20 0f 45 f7 0f 45 fb 83 c1 07 09 f2 09 f8 8b 75 e0 80 7d f3 00 78 ?? }
    condition:
        3 of them
}

rule rustc_std_1_66_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.66.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.66.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 35 instructions, picblockhash 0x0e37b544f163fa71
        $b0 = { 8b 75 1c 89 75 c0 56 e8 ?? ?? ?? ?? 83 c4 04 89 45 e8 c7 45 c8 00 00 00 00 8d 45 c8 50 56 e8 ?? ?? ?? ?? 83 c4 08 83 7d c8 01 89 c3 83 db 00 56 8b 75 e8 e8 ?? ?? ?? ?? 83 c4 04 8d 4d c0 85 f6 8d 55 bc 89 5d a0 89 45 a4 89 5d d4 89 45 dc 89 4d bc 89 4d b8 89 c1 8d 4d b8 89 55 a8 c7 45 ac 48 86 4c 00 89 4d b0 c7 45 b4 60 86 4c 00 74 ?? }
        // 34 instructions, picblockhash 0x4b82d48c1b4f58b8
        $b1 = { 55 89 e5 53 57 56 83 ec 3c 8b 01 89 d6 8b 55 08 89 cb 8b 49 04 c7 45 b8 d4 67 4c 00 c7 45 bc 04 00 00 00 c7 45 c0 00 00 00 00 89 45 dc 8b 43 08 8b 7a 24 c7 45 e0 80 82 41 00 89 4d e4 c7 45 e8 80 82 41 00 89 45 ec 8d 45 dc c7 45 f0 a0 82 41 00 89 45 c8 c7 45 cc 03 00 00 00 8d 4d b8 8d 45 d0 51 56 50 ff d7 83 c4 0c 80 7d d0 03 75 ?? }
        // 22 instructions, picblockhash 0x11a9da4f976f5f04
        $b2 = { 0f b6 05 ?? ?? ?? ?? 8b 45 08 0f b6 4d 0c c7 45 d0 0c 50 4c 00 c7 45 d4 01 00 00 00 c7 45 d8 00 00 00 00 8b 40 24 88 4d f3 8d 4d f3 89 4d e8 8d 4d e8 c7 45 ec 90 c8 44 00 89 4d e0 c7 45 e4 01 00 00 00 8d 4d d0 51 57 56 ff d0 83 c4 0c 84 db 75 ?? }
        // 9 instructions, picblockhash 0x3876228be215fba2
        $b3 = { 55 89 e5 57 56 8b 7d 08 8b 77 18 8b 0e 85 c9 74 ?? }
        // 9 instructions, picblockhash 0xce41c5187eaf8269
        $b4 = { 55 89 e5 57 56 8b 7d 08 8b 77 0c 8b 0e 85 c9 74 ?? }
        // 9 instructions, picblockhash 0x6f2bc961a2d1c6b4
        $b5 = { 55 89 e5 57 56 8b 7d 08 8b 77 08 8b 0e 85 c9 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_67_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.67.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.67.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 35 instructions, picblockhash 0x26114b4c4bb9fae2
        $b0 = { 8b 75 1c 89 75 c0 56 e8 ?? ?? ?? ?? 83 c4 04 89 45 e8 c7 45 c8 00 00 00 00 8d 45 c8 50 56 e8 ?? ?? ?? ?? 83 c4 08 83 7d c8 01 89 c3 83 db 00 56 8b 75 e8 e8 ?? ?? ?? ?? 83 c4 04 8d 4d c0 85 f6 8d 55 bc 89 5d b0 89 45 b4 89 5d d4 89 45 dc 89 4d bc 89 4d b8 89 c1 8d 4d b8 89 55 a0 c7 45 a4 14 00 4d 00 89 4d a8 c7 45 ac 2c 00 4d 00 74 ?? }
        // 22 instructions, picblockhash 0xd696b560aad5df4a
        $b1 = { c6 47 11 01 8d 57 0c 8d 4d ec 53 50 e8 ?? ?? ?? ?? 83 c4 08 80 7d ec 00 8b 4d f0 c6 47 11 00 0f 94 c0 83 f9 06 0f 94 c2 31 f6 84 d0 b8 04 00 00 00 8b 55 e8 0f 44 45 ec 0f 44 f1 89 72 04 89 02 eb ?? }
        // 13 instructions, picblockhash 0x889576f852daba33
        $b2 = { 8b 77 08 8b 4f 04 01 f1 53 50 51 e8 ?? ?? ?? ?? 83 c4 0c 8b 45 e8 01 de 89 77 08 c6 00 04 eb ?? }
        // 12 instructions, picblockhash 0x7fc429f17e416b5d
        $b3 = { 0f b6 4d f3 0f b7 55 f1 8b 7d ed 0f b6 c0 c1 e1 10 09 ca 0f a4 fa 08 c1 e7 08 09 f8 89 53 04 89 03 eb ?? }
        // 12 instructions, picblockhash 0xa94e44aa1b8d9faf
        $b4 = { 55 89 e5 53 57 56 83 ec 24 89 ce e8 ?? ?? ?? ?? b3 01 3c 02 88 45 f3 0f 84 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0x3817125ba6c11673
        $b5 = { 0f b6 4d f3 0f b7 55 f1 8b 7d ed 0f b6 c0 c1 e1 10 09 ca 0f a4 fa 08 c1 e7 08 09 f8 89 56 04 89 06 }
    condition:
        3 of them
}

rule rustc_std_1_68_2_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.68.2 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.68.2"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 13 instructions, picblockhash 0xdeb9cd3dbe9f958e
        $b0 = { 89 da 8b 5f 08 8b 4f 04 01 d9 52 50 51 e8 ?? ?? ?? ?? 83 c4 0c 03 5d 0c c6 06 04 89 5f 08 eb ?? }
        // 6 instructions, picblockhash 0xf68afa0092f17403
        $b1 = { 55 89 e5 b8 27 ca 12 6b ba ec 57 ec 79 5d c3 }
        // 6 instructions, picblockhash 0x25879d69353419cb
        $b2 = { 55 89 e5 b8 10 56 c6 5b ba 5e 23 58 db 5d c3 }
        // 6 instructions, picblockhash 0x637f385618ea1fed
        $b3 = { 8b 55 f0 8b 4d ed 89 53 04 89 4b 01 88 03 eb ?? }
        // 6 instructions, picblockhash 0xecc7598205887e0a
        $b4 = { 55 89 e5 b8 5a 6f e3 05 ba 1d d2 fa ca 5d c3 }
        // 6 instructions, picblockhash 0x80104844eb30d0d5
        $b5 = { 55 89 e5 b8 84 da 8a 70 ba a0 9c ed 6d 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_69_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.69.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.69.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 25 instructions, picblockhash 0x014dcaa05b774d5a
        $b0 = { 55 89 e5 53 57 56 83 ec 10 8b 45 10 8b 4d 0c 8b 7d 08 8d 55 e8 f2 0f 10 00 8b 40 08 89 4d e4 89 45 f0 f2 0f 11 45 e8 31 c0 80 7f 0c 02 0f 45 c7 50 ff 77 10 e8 ?? ?? ?? ?? 83 c4 08 80 7f 0c 02 89 c3 74 ?? }
        // 18 instructions, picblockhash 0x29704f89169db23d
        $b1 = { c0 e0 03 83 c2 02 88 e5 83 c7 fe 02 45 eb 89 55 f0 04 08 0f b6 c0 f6 f5 0f b6 d4 31 c0 28 d5 84 d2 0f b6 d5 0f 44 d0 0f b6 d2 29 d7 73 ?? }
        // 12 instructions, picblockhash 0x057e5a0586ab4967
        $b2 = { 55 89 e5 53 57 56 83 e4 f8 83 ec 58 8b 39 e8 ?? ?? ?? ?? 5e 85 ff 74 ?? }
        // 11 instructions, picblockhash 0x837fe3f36ecb4d94
        $b3 = { 66 0f 70 d1 ee 66 0f 7e c9 66 0f 70 c1 55 66 0f 70 d9 ff 66 0f 7e d6 66 0f 7e c0 66 0f 7e da 39 f1 8b 75 18 19 d0 73 ?? }
        // 10 instructions, picblockhash 0x56c0be3520af7cfd
        $b4 = { 66 0f 70 c1 55 66 0f 70 d1 ff 66 0f 70 c9 ee 89 d0 88 f3 66 0f 7e c1 66 0f 7e d7 66 0f 7e ce 0f ac c8 10 c1 e9 10 }
        // 8 instructions, picblockhash 0x18d26ff4cff590fb
        $b5 = { 51 6a 01 68 04 94 4c 00 56 ff 54 24 14 31 c0 86 06 e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_70_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.70.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.70.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 23 instructions, picblockhash 0x276332fd2a9bf321
        $b0 = { 8b 55 e8 c7 46 04 00 00 00 00 c7 06 01 00 00 00 0f 10 45 c0 f2 0f 10 4d d0 8b 7d e4 89 56 0c 8b 55 ec 89 56 08 8b 55 dc 0f 11 46 10 f2 0f 11 4e 20 89 56 2c 8b 55 e0 89 56 28 8b 55 d8 c7 46 30 01 00 00 00 89 56 34 c7 46 38 01 00 00 00 89 7e 3c 89 4e 40 89 46 44 eb ?? }
        // 22 instructions, picblockhash 0x9af7de2c06c8f2d6
        $b1 = { 8b 45 ec c6 45 ec 13 89 45 c9 0f b7 55 ca 8b 45 c2 8b 4d c6 66 89 55 d5 0f b6 55 cc 66 89 45 dc 88 55 d7 89 4d d1 89 45 cd c7 45 d8 00 00 00 00 0f a4 c1 08 8b 5d d4 0f b6 55 cf 89 4d e4 89 de 88 55 de 31 d2 c1 ee 08 e9 ?? ?? ?? ?? }
        // 19 instructions, picblockhash 0x7f836336a92b1576
        $b2 = { c0 e0 03 83 c2 02 88 65 e4 88 4d ea 83 c7 fe 02 45 eb 89 55 ec 04 08 0f b6 c0 f6 f5 0f b6 d4 31 c0 28 d5 84 d2 0f b6 d5 0f 44 d0 0f b6 ca 29 cf 73 ?? }
        // 18 instructions, picblockhash 0x9dc346a56f10901a
        $b3 = { 8d 45 f0 89 55 dc 88 5d f0 8d 7d f1 66 c7 45 f1 00 00 c6 45 f3 00 89 4d d4 89 45 e0 89 55 e4 8b 45 e8 8d 54 12 fe 89 55 d8 8b 55 ec 8d 58 fe 89 5d d0 8d 74 16 02 31 db eb ?? }
        // 18 instructions, picblockhash 0xd8038fbe5e1f62b4
        $b4 = { 55 89 e5 53 57 56 83 ec 18 8b 45 08 8b 7d 10 31 db c7 45 f0 00 00 00 00 8b 48 08 8b 10 8b 40 04 89 45 ec 31 c0 89 4d e4 89 55 e8 eb ?? }
        // 18 instructions, picblockhash 0x492df78316023772
        $b5 = { 8b 55 ec 01 ca 8b 4d f0 89 51 04 8b 55 08 89 79 08 89 51 0c 0f b6 55 e4 89 59 10 89 71 14 88 51 18 0f b6 55 eb 88 51 19 8b 55 bc 66 89 51 1a 8a 75 ea 88 71 1c e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_71_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.71.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.71.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 27 instructions, picblockhash 0x87ffc57ba96930fb
        $b0 = { 55 89 e5 53 57 56 50 89 4d f0 0f b6 09 89 d7 31 c0 89 ca 80 c2 fa 0f b6 da 43 80 fa 04 0f b6 17 0f 43 d8 88 d6 80 c6 fa 0f b6 f6 46 80 fe 04 0f 43 f0 39 f3 e8 ?? ?? ?? ?? 5e 75 ?? }
        // 22 instructions, picblockhash 0x6cb642df365457b8
        $b1 = { 8b 45 f0 c6 45 f0 13 89 45 c9 0f b7 55 ca 8b 45 c2 8b 4d c6 66 89 55 d5 0f b6 55 cc 66 89 45 dc 88 55 d7 89 4d d1 89 45 cd c7 45 d8 00 00 00 00 0f a4 c1 08 8b 5d d4 0f b6 55 cf 89 4d e4 89 de 88 55 de 31 d2 c1 ee 08 e9 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0xe6a44dfb4d190203
        $b2 = { c0 e0 03 83 c2 02 88 65 ea 83 c7 fe 02 45 eb 89 55 f0 04 08 0f b6 c0 f6 f1 0f b6 d4 31 c0 28 d1 84 d2 0f b6 d1 0f 44 d0 0f b6 ca 29 cf 73 ?? }
        // 18 instructions, picblockhash 0xc9f65a019fe4d966
        $b3 = { 01 4d f0 8b 4d ec 0f b6 55 e4 88 51 04 0f b6 55 eb 88 51 05 8b 55 bc 66 89 51 06 8b 55 f0 89 51 08 8b 55 08 89 79 0c 89 51 10 8a 75 ea 89 59 14 89 71 18 88 71 1c e9 ?? ?? ?? ?? }
        // 17 instructions, picblockhash 0xd0b97c0fe6a85375
        $b4 = { 8b 42 04 8b 3a 8b 5a 08 8d 4c 24 18 8b 10 e8 ?? ?? ?? ?? 8b 03 89 e1 89 fa 83 c0 08 50 8d 44 24 1c 50 e8 ?? ?? ?? ?? 83 c4 08 83 3e 02 75 ?? }
        // 17 instructions, picblockhash 0xfa4553328d2466ce
        $b5 = { 55 89 e5 53 57 56 83 ec 38 8b 45 0c 8b 70 14 8b 78 18 6a 0c 68 50 ef 4d 00 56 ff 57 0c 83 c4 0c b3 01 84 c0 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_72_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.72.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.72.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 43 instructions, picblockhash 0x93ed2161a23bf209
        $b0 = { 8b 4c 24 50 8b 54 24 20 8b 44 24 48 8b 7c 24 4c f2 0f 10 44 24 68 8b 5c 24 34 83 3c 24 00 89 4c 24 14 8b 4c 24 54 89 4c 24 08 8b 4c 24 10 89 0a 8b 4c 24 18 89 4a 04 8b 4c 24 1c 89 4a 08 8b 0c 24 89 4a 0c 8b 4c 24 14 89 42 10 89 7a 14 89 4a 18 8b 4c 24 08 89 4a 1c 8b 4c 24 58 89 4c 24 0c 89 4a 20 8b 4c 24 5c 89 4c 24 24 89 4a 24 8b 4c 24 60 89 4c 24 28 89 4a 28 8b 4c 24 64 89 4a 2c 89 4c 24 04 8b 4c 24 74 f2 0f 11 42 30 89 4a 3c 8b 4c 24 70 89 4a 38 89 f9 0f 84 ?? ?? ?? ?? }
        // 25 instructions, picblockhash 0x53024eb1a5665062
        $b1 = { f2 0f 10 4a 30 f2 0f 10 52 18 f2 0f 10 42 38 f2 0f 10 5a 20 8d bc 24 a8 00 00 00 b9 12 00 00 00 f2 0f 11 4b 10 f2 0f 10 4a 28 f2 0f 11 94 24 a0 00 00 00 f2 0f 10 12 f2 0f 11 43 18 f2 0f 11 1b f2 0f 11 4b 08 f2 0f 10 4a 10 f2 0f 11 94 24 88 00 00 00 83 c3 20 f2 0f 11 8c 24 98 00 00 00 f2 0f 10 4a 08 f2 0f 11 8c 24 90 00 00 00 f3 a5 8d b4 24 88 00 00 00 b9 1a 00 00 00 89 df f3 a5 e9 ?? ?? ?? ?? }
        // 25 instructions, picblockhash 0x43701cabd1e8c3e7
        $b2 = { 8b 5c 24 34 8b 44 24 14 89 3b 89 43 04 89 73 08 89 53 0c 8b 54 24 20 8b 74 24 24 89 53 10 8b 54 24 28 89 73 14 8b 74 24 04 89 53 18 8b 54 24 18 89 73 1c 8b 34 24 89 53 20 8b 54 24 1c 89 73 24 89 4b 28 89 53 2c 89 4b 30 8b 4c 24 30 89 4b 34 c6 43 78 02 }
        // 21 instructions, picblockhash 0x98fc6bf1f5c14faa
        $b3 = { 8b 8c 24 88 00 00 00 8b 74 24 28 8b 7d 08 89 5c 24 28 8d 14 81 89 54 24 30 8b 54 24 24 89 74 24 24 8b 77 40 8b 7f 44 89 54 24 20 8b 94 24 8c 00 00 00 8b 07 89 74 24 04 8b 74 24 08 31 ff 89 54 24 1c 8b 54 24 0c 83 c0 08 89 44 24 18 e9 ?? ?? ?? ?? }
        // 19 instructions, picblockhash 0x1fc96b0641a092c7
        $b4 = { 8d 8c 24 90 00 00 00 8d 44 24 58 89 54 24 18 89 7c 24 1c 89 1c 24 f2 0f 10 41 20 f2 0f 10 49 10 f2 0f 11 40 18 f2 0f 10 41 18 f2 0f 11 48 08 f2 0f 11 40 10 f2 0f 10 41 08 f2 0f 11 00 8b 41 04 f2 0f 10 41 fc 8b 4c 24 08 89 44 24 50 f2 0f 11 44 24 48 89 4c 24 10 }
        // 18 instructions, picblockhash 0x7b9acdec10e944d7
        $b5 = { 55 89 e5 53 57 56 83 e4 f8 83 ec 50 8b 45 0c 8b 70 14 8b 78 18 6a 0c 68 50 59 4e 00 56 ff 57 0c 83 c4 0c b3 01 84 c0 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_73_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.73.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.73.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 12 instructions, picblockhash 0x2fddba0ea86b4901
        $b0 = { 55 89 e5 53 57 56 83 e4 f8 83 ec 40 8b 39 e8 ?? ?? ?? ?? 5e 85 ff 0f 84 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0xcd6d2ac1a2cd5d3e
        $b1 = { 89 5c 24 14 8d 58 01 89 54 24 08 0f b6 14 07 89 59 08 89 5c 24 04 8b 59 0c 43 81 fb f4 01 00 00 89 59 0c 0f 87 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0x94f7675eee6b196b
        $b2 = { 8b 7d 0c 89 11 89 71 04 c7 41 10 00 00 00 00 89 79 08 89 41 0c 83 c4 18 5e 5f 5d c3 }
        // 9 instructions, picblockhash 0x3c2bc06abe8d02e3
        $b3 = { 55 89 e5 8b 45 08 c7 40 0c 21 c5 6f 5b c7 40 08 4b c4 ee 66 c7 40 04 b7 07 4c 6e c7 00 3b e1 3a 1c 5d c3 }
        // 9 instructions, picblockhash 0xff7b3f4f4791103f
        $b4 = { 55 89 e5 8b 45 08 c7 40 0c d9 8f 95 49 c7 40 08 c7 a6 18 d3 c7 40 04 c4 10 cb 6c c7 00 4e 10 03 8d 5d c3 }
        // 9 instructions, picblockhash 0x3ed79425b05fcff4
        $b5 = { 55 89 e5 8b 45 08 c7 40 0c d9 89 9e 1d c7 40 08 c6 a6 90 d7 c7 40 04 9d ae b3 34 c7 00 0c 92 12 30 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_74_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.74.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.74.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 46 instructions, picblockhash 0x2bb1d194f3b76310
        $b0 = { 8b 4c 24 60 8b 74 24 30 8b 54 24 5c 8b 44 24 58 89 5c 24 4c f2 0f 10 44 24 78 89 4c 24 18 8b 4c 24 64 89 14 24 89 4c 24 20 8b 4c 24 38 89 0e 8b 4c 24 34 89 4e 04 89 5e 08 8b 5c 24 48 8b 4c 24 18 89 5e 0c 89 46 10 89 56 14 89 4e 18 8b 4c 24 20 8b 54 24 68 85 db 89 f3 89 4e 1c 89 54 24 1c 89 56 20 8b 54 24 6c 8b 4c 24 74 89 54 24 10 89 56 24 8b 54 24 70 89 4c 24 24 89 56 28 89 54 24 28 8b 94 24 84 00 00 00 89 4e 2c f2 0f 11 46 30 8b 4c 24 18 89 56 3c 8b 94 24 80 00 00 00 89 56 38 8b 75 08 8b 54 24 08 0f 84 ?? ?? ?? ?? }
        // 27 instructions, picblockhash 0x9b8393d5c62cb730
        $b1 = { 8b 4f 20 8b 53 24 89 5c 24 30 89 4c 24 44 8b 4f 34 89 54 24 10 8b 53 2c 89 4c 24 40 8b 4f 30 89 54 24 24 89 4c 24 04 8b 4f 0c 89 4c 24 14 8b 4f 08 89 4c 24 2c 8b 4f 14 89 4c 24 0c 8b 4f 10 89 4c 24 3c 8b 4f 18 89 4c 24 54 8b 4f 44 8b 7f 24 89 4c 24 50 8b 4b 14 89 0c 24 8b 4b 18 }
        // 25 instructions, picblockhash 0xdf1941b1f311b35f
        $b2 = { f2 0f 10 4b 30 f2 0f 10 53 18 f2 0f 10 43 38 f2 0f 10 5b 20 8d bc 24 b8 00 00 00 b9 12 00 00 00 f2 0f 11 4a 10 f2 0f 10 4b 28 f2 0f 11 94 24 b0 00 00 00 f2 0f 10 13 f2 0f 11 42 18 f2 0f 11 1a f2 0f 11 4a 08 f2 0f 10 4b 10 f2 0f 11 94 24 98 00 00 00 83 c2 20 f2 0f 11 8c 24 a8 00 00 00 f2 0f 10 4b 08 f2 0f 11 8c 24 a0 00 00 00 f3 a5 8d b4 24 98 00 00 00 b9 1a 00 00 00 89 d7 f3 a5 e9 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0x2d14fcdd6b31fcf2
        $b3 = { 89 3b 89 73 04 89 4b 08 8b 4c 24 10 89 53 0c 89 4b 10 8b 4c 24 28 89 4b 14 8b 4c 24 24 89 4b 18 8b 4c 24 04 89 4b 1c 8b 4c 24 0c 89 4b 20 8b 0c 24 89 4b 24 8b 4c 24 2c 89 43 28 89 4b 2c 8b 4c 24 14 89 43 30 89 4b 34 c6 43 78 02 }
        // 17 instructions, picblockhash 0x9b0b85e1a49dc92e
        $b4 = { 8d 04 b6 8b 74 24 44 89 4c 24 0c 47 8d 04 c6 89 04 91 8b 4c 24 2c 42 8d 04 7f 89 94 24 a0 00 00 00 29 f9 8b 7c 24 04 8d 3c c7 89 d0 89 7c 24 04 8b 7d 08 0f 85 ?? ?? ?? ?? }
        // 16 instructions, picblockhash 0xd7c27d470c2afbc7
        $b5 = { 8d 8c 24 a0 00 00 00 8d 44 24 68 89 74 24 48 f2 0f 10 41 20 f2 0f 10 49 10 8b 59 04 f2 0f 11 40 18 f2 0f 10 41 18 f2 0f 11 48 08 f2 0f 11 40 10 f2 0f 10 41 08 f2 0f 11 00 f2 0f 10 41 fc 89 5c 24 60 89 d3 f2 0f 11 44 24 58 }
    condition:
        3 of them
}

rule rustc_std_1_75_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.75.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.75.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 40 instructions, picblockhash 0x6ee44f6b5ad35b34
        $b0 = { 89 54 24 34 89 16 8b 54 24 38 8b 4c 24 5c 8b 44 24 58 f2 0f 10 44 24 78 85 db 89 56 04 8b 54 24 50 89 4c 24 04 8b 4c 24 60 89 56 08 8b 54 24 04 89 4c 24 14 89 5e 0c 8b 4c 24 64 89 46 10 8b 5d 08 89 56 14 8b 54 24 14 89 4c 24 1c 89 56 18 89 4e 1c 8b 54 24 68 8b 4c 24 6c 89 56 20 89 4c 24 18 89 4e 24 8b 4c 24 70 89 4c 24 28 89 4e 28 8b 4c 24 74 89 4e 2c 89 4c 24 20 8b 8c 24 84 00 00 00 f2 0f 11 46 30 89 4e 3c 8b 8c 24 80 00 00 00 89 4e 38 0f 84 ?? ?? ?? ?? }
        // 29 instructions, picblockhash 0xcc9d4a3c0259ee46
        $b1 = { 8b 53 20 8b 4b 18 89 7c 24 1c 8b 7b 24 89 54 24 40 8b 53 34 89 4c 24 54 8b 4b 44 89 54 24 0c 8b 53 30 89 4c 24 48 89 54 24 2c 8b 53 0c 89 54 24 10 8b 53 08 89 54 24 08 8b 53 14 89 54 24 44 8b 53 10 89 54 24 3c 8b 56 14 89 54 24 04 8b 56 18 89 54 24 14 8b 56 24 89 54 24 18 8b 56 2c 89 54 24 20 8b 54 24 24 }
        // 24 instructions, picblockhash 0x1c27d3c6d1fd8445
        $b2 = { 8b 5c 24 4c 89 33 89 43 04 89 53 08 8b 54 24 18 89 7b 0c 8b 74 24 28 89 53 10 8b 54 24 20 89 73 14 8b 74 24 0c 89 53 18 8b 54 24 08 89 73 1c 8b 74 24 04 89 53 20 8b 54 24 10 89 73 24 89 4b 28 89 53 2c 89 4b 30 8b 4c 24 2c 89 4b 34 c6 43 78 02 }
        // 18 instructions, picblockhash 0x075d034d8ad37e10
        $b3 = { 8b 44 24 0c 8b 4c 24 40 47 8d 04 80 8d 04 c1 8b 4c 24 08 89 04 8a 41 29 fb 8d 04 7f 89 d7 8b 54 24 10 89 4c 24 08 89 8c 24 a0 00 00 00 8d 14 c2 89 54 24 10 89 fa 0f 85 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0x090c9a4abf0827c4
        $b4 = { 8b 84 24 9c 00 00 00 8b 8c 24 98 00 00 00 31 f6 89 44 24 10 8b 44 24 08 8d 04 81 89 44 24 2c 8b 45 08 8b 78 44 8b 50 40 8b 07 89 54 24 0c 8b 54 24 1c 8b 7c 24 24 83 c0 08 89 44 24 08 8b 44 24 14 eb ?? }
        // 17 instructions, picblockhash 0x330b2bb71383f056
        $b5 = { f2 0f 10 8c 24 c0 00 00 00 0f b6 84 24 d0 00 00 00 f2 0f 10 84 24 c8 00 00 00 f2 0f 10 94 24 b0 00 00 00 f2 0f 11 4c 24 68 f2 0f 10 8c 24 b8 00 00 00 88 44 24 78 f2 0f 11 44 24 70 f2 0f 11 54 24 58 f2 0f 11 4c 24 60 8d 44 24 58 50 6a 00 6a 00 e8 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_76_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.76.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.76.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 45 instructions, picblockhash 0x5833fe106e5ce471
        $b0 = { 8b 44 24 58 89 54 24 30 8b 74 24 08 8b 4c 24 64 f2 0f 10 44 24 78 89 44 24 24 8b 44 24 5c 89 4c 24 2c 85 f6 89 04 24 8b 44 24 60 89 44 24 0c 8b 44 24 18 89 10 8b 54 24 3c 89 50 04 8b 54 24 48 89 50 08 8b 54 24 24 89 70 0c 8b 75 08 89 50 10 8b 14 24 89 50 14 8b 54 24 0c 89 50 18 89 48 1c 8b 54 24 68 8b 4c 24 6c 89 50 20 89 4c 24 10 89 48 24 8b 4c 24 70 89 4c 24 1c 89 48 28 8b 4c 24 74 89 48 2c 89 4c 24 28 8b 8c 24 84 00 00 00 f2 0f 11 40 30 89 48 3c 8b 8c 24 80 00 00 00 89 48 38 8b 4c 24 28 0f 84 ?? ?? ?? ?? }
        // 30 instructions, picblockhash 0xe8ef567a706c1d4f
        $b1 = { 89 4c 24 24 8b 4e 20 89 7c 24 1c 8b 7e 24 8b 54 24 08 89 44 24 18 89 4c 24 38 8b 4e 34 89 4c 24 54 8b 4e 30 89 4c 24 04 8b 4e 0c 89 4c 24 14 8b 4e 08 89 4c 24 34 8b 4e 14 89 4c 24 20 8b 4e 10 89 4c 24 40 8b 4e 18 89 4c 24 50 8b 4e 44 89 4c 24 4c 8b 48 14 89 0c 24 8b 48 18 89 4c 24 0c 8b 48 24 89 4c 24 10 8b 48 2c }
        // 25 instructions, picblockhash 0xc7142f21e45bb0af
        $b2 = { f2 0f 10 48 30 f2 0f 10 50 18 f2 0f 10 40 38 f2 0f 10 58 20 8d bc 24 b8 00 00 00 b9 12 00 00 00 f2 0f 11 4b 10 f2 0f 10 48 28 f2 0f 11 94 24 b0 00 00 00 f2 0f 10 10 f2 0f 11 43 18 f2 0f 11 1b f2 0f 11 4b 08 f2 0f 10 48 10 f2 0f 11 94 24 98 00 00 00 83 c3 20 f2 0f 11 8c 24 a8 00 00 00 f2 0f 10 48 08 f2 0f 11 8c 24 a0 00 00 00 f3 a5 8d b4 24 98 00 00 00 b9 1a 00 00 00 89 df f3 a5 e9 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0xc0de0b3884eaa543
        $b3 = { 89 3b 89 43 04 89 53 08 89 4b 0c 8b 54 24 10 8b 4c 24 1c 89 53 10 89 4b 14 8b 54 24 28 8b 4c 24 04 89 53 18 89 4b 1c 8b 54 24 20 8b 0c 24 89 53 20 89 4b 24 8b 54 24 34 8b 4c 24 14 89 73 28 89 53 2c 89 73 30 89 4b 34 c6 43 78 02 }
        // 21 instructions, picblockhash 0xb92b112f444baebf
        $b4 = { f2 0f 10 84 24 f0 04 00 00 8b 84 24 d4 04 00 00 f2 0f 10 8c 24 48 02 00 00 f2 0f 10 94 24 50 02 00 00 f2 0f 11 84 24 88 03 00 00 f2 0f 10 84 24 e8 04 00 00 89 84 24 18 01 00 00 f2 0f 11 84 24 80 03 00 00 f2 0f 10 84 24 e0 04 00 00 f2 0f 11 84 24 78 03 00 00 f2 0f 10 84 24 d8 04 00 00 f2 0f 11 84 24 70 03 00 00 f2 0f 10 84 24 cc 04 00 00 f2 0f 11 94 24 58 03 00 00 f2 0f 11 8c 24 50 03 00 00 f2 0f 11 84 24 10 01 00 00 f2 0f 11 84 24 60 03 00 00 f2 0f 11 8c 24 00 01 00 00 f2 0f 11 94 24 08 01 00 00 f3 0f 7e 84 24 18 01 00 00 66 0f d6 84 24 68 03 00 00 }
        // 18 instructions, picblockhash 0x2bba157750d5b334
        $b5 = { 8b 84 24 98 00 00 00 31 ff 89 44 24 34 89 f0 8b b4 24 9c 00 00 00 8d 04 86 89 44 24 14 8b 45 08 8b 50 44 8b 48 40 8b 02 89 4c 24 04 8b 54 24 2c 8b 4c 24 08 83 c0 08 89 44 24 20 8b 44 24 0c eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_77_2_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.77.2 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.77.2"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 54 instructions, picblockhash 0x75105b2e87ec6d8b
        $b0 = { 89 55 d4 0f bd c6 ba 3f 00 00 00 89 7d d0 c7 45 ec ff 07 00 00 c7 45 f0 00 00 00 00 0f 45 d0 0f bd cb 83 f2 1f 83 f1 1f 83 c2 20 85 db 0f 44 ca 31 c0 0f a5 f3 d3 e6 f6 c1 20 89 4d c8 89 f9 0f 45 de 0f 45 f0 c1 e1 04 8b b9 18 40 4c 00 89 4d d8 89 f8 f7 e6 89 45 dc 8b 81 1c 40 4c 00 89 55 e0 89 45 e4 f7 e6 89 c1 89 f8 03 4d e0 83 d2 00 89 55 e8 f7 e3 01 c8 89 d7 13 7d e8 89 45 e0 8b 45 e4 0f 92 45 e8 f7 e3 89 c1 01 f9 0f b6 7d e8 11 fa 89 55 e4 89 ca 89 c9 f7 d1 f7 c1 ff 01 00 00 75 ?? }
        // 42 instructions, picblockhash 0x35bd4977d80238b9
        $b1 = { 89 54 24 30 89 16 8b 54 24 38 8b 4c 24 5c 8b 44 24 58 85 db 89 56 04 8b 54 24 50 89 4c 24 04 8b 4c 24 60 89 56 08 8b 54 24 04 89 4c 24 14 89 5e 0c 8b 4c 24 64 89 46 10 8b 5d 08 89 56 14 8b 54 24 14 89 4c 24 20 89 56 18 89 4e 1c 8b 54 24 68 8b 4c 24 6c 89 56 20 89 4c 24 18 89 4e 24 8b 4c 24 70 89 4c 24 28 89 4e 28 8b 4c 24 74 89 4c 24 34 89 4e 2c 8b 4c 24 78 89 4e 30 8b 4c 24 7c 89 4e 34 8b 8c 24 84 00 00 00 89 4e 3c 8b 8c 24 80 00 00 00 89 4e 38 0f 84 ?? ?? ?? ?? }
        // 35 instructions, picblockhash 0xdf2991e10df8ef66
        $b2 = { 8b 45 d8 89 55 e8 8d 80 18 40 4c 00 8b 78 08 8b 48 0c 89 f8 89 4d d8 f7 e6 89 c8 89 55 cc f7 e6 89 c1 89 d6 89 f8 03 4d cc 83 d6 00 f7 e3 01 c8 8b 45 d8 89 d7 11 f7 8b 75 d4 0f 92 c1 0f b6 c9 f7 e3 8b 5d e4 01 f8 8b 7d d0 11 ca 01 45 dc 11 55 e0 8b 55 e8 83 d2 00 83 d3 00 eb ?? }
        // 27 instructions, picblockhash 0xe117c1771109558f
        $b3 = { 8b 53 20 8b 4b 18 89 7c 24 20 8b 7b 24 89 54 24 40 8b 53 34 89 4c 24 54 8b 4b 44 89 54 24 0c 8b 53 30 89 4c 24 48 89 54 24 1c 8b 53 0c 89 54 24 10 8b 53 08 89 54 24 08 8b 53 14 89 54 24 44 8b 53 10 89 54 24 3c 8b 56 14 89 54 24 04 8b 56 18 89 54 24 14 8b 56 24 89 54 24 18 8b 54 24 24 }
        // 24 instructions, picblockhash 0xad8d197667dfea80
        $b4 = { 8b 5c 24 4c 89 0b 89 43 04 89 53 08 8b 54 24 18 8b 4c 24 28 89 7b 0c 89 53 10 89 4b 14 8b 54 24 34 8b 4c 24 0c 89 53 18 89 4b 1c 8b 54 24 08 8b 4c 24 04 89 53 20 89 4b 24 8b 54 24 10 8b 4c 24 1c 89 73 28 89 73 2c 89 53 30 89 4b 34 c6 43 78 02 }
        // 18 instructions, picblockhash 0x256320cb57596f0c
        $b5 = { 8b 84 24 98 00 00 00 8b b4 24 9c 00 00 00 8b 54 24 20 89 44 24 10 8b 44 24 08 8d 04 86 89 44 24 1c 8b 45 08 8b 78 44 8b 48 40 8b 07 8b 7c 24 24 89 4c 24 0c 31 c9 83 c0 08 89 44 24 08 8b 44 24 14 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_78_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.78.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.78.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 46 instructions, picblockhash 0x557337eccce758f7
        $b0 = { 89 54 24 50 8d 57 01 48 89 74 24 54 89 54 24 24 89 44 24 28 31 c0 8a 3f 8b 54 24 58 88 7c 24 18 8b 5c 24 5c 8b 7c 24 14 89 44 24 08 29 ca 01 da 89 57 08 8b 54 24 4c 8b 7c 24 1c 89 54 24 0c c7 07 00 00 00 00 89 5f 04 88 47 08 8b 54 24 50 0f b7 44 24 0d 66 89 47 0d 8b 44 24 09 89 47 09 0f b6 44 24 0f 88 47 0f 8b 44 24 44 89 77 14 8b 74 24 40 89 47 10 8b 44 24 24 89 47 18 8b 44 24 28 89 47 1c 0f b6 44 24 18 88 47 20 0f b6 44 24 23 88 47 21 8b 44 24 54 66 89 47 22 89 77 24 89 57 28 e9 ?? ?? ?? ?? }
        // 22 instructions, picblockhash 0x3a7fd88e8fc16856
        $b1 = { 8b 46 04 f2 0f 10 47 30 6b ca 38 42 f2 0f 11 44 08 30 f2 0f 10 47 28 f2 0f 11 44 08 28 f2 0f 10 47 20 f2 0f 11 44 08 20 f2 0f 10 47 18 f2 0f 11 44 08 18 f2 0f 10 47 10 f2 0f 11 44 08 10 f2 0f 10 07 f2 0f 10 4f 08 f2 0f 11 4c 08 08 f2 0f 11 04 08 89 56 08 5e 5f 5d c3 }
        // 21 instructions, picblockhash 0xc92fc310201e26ba
        $b2 = { 89 7c 24 2b 31 f6 c6 44 24 18 13 0f b7 44 24 2c f3 0f 7e 44 24 24 66 89 44 24 38 0f b6 44 24 2e 88 44 24 3a 66 0f d6 44 24 30 0f b7 44 24 30 66 89 44 24 48 0f b6 44 24 32 88 44 24 4a 66 0f 7e c0 0f c6 c0 55 66 0f 7e c1 0f a4 c1 08 8b 44 24 37 89 c7 c1 ef 08 e9 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0x540b2116e946775e
        $b3 = { 89 4c 24 1c 83 c0 fc 8d 4f 04 89 74 24 54 0f b6 77 02 89 54 24 14 8d 54 24 24 89 4c 24 24 89 44 24 28 8d 4c 24 30 8a 7f 03 0f b6 7c 24 23 57 e8 ?? ?? ?? ?? 83 c4 04 0f b6 44 24 30 3c 4b 0f 85 ?? ?? ?? ?? }
        // 17 instructions, picblockhash 0x15a71376f188d325
        $b4 = { 89 cf 8b 09 bb 04 00 00 00 8d 04 09 39 f0 0f 47 f0 31 d2 81 fe ab aa aa 0a 0f 92 c2 83 fe 05 0f 42 f3 c1 e2 02 85 c9 8d 04 b5 00 00 00 00 8d 04 40 89 45 f0 74 ?? }
        // 17 instructions, picblockhash 0x6ec522a7edd82d57
        $b5 = { 8b 5c 24 2c 89 44 24 40 89 4c 24 44 89 54 24 48 89 74 24 4c 0f b6 83 c9 00 00 00 8b 55 10 8d 74 24 40 89 e1 56 ff b3 f4 00 00 00 50 e8 ?? ?? ?? ?? 83 c4 0c 0f b6 04 24 3c 4b 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_79_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.79.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.79.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 16 instructions, picblockhash 0x446424b4f33e3a6e
        $b0 = { 8b 44 24 04 bf 01 00 00 00 8b 54 24 08 89 c6 c1 ee 1f 85 c0 b8 8e f2 4b 00 0f 48 f8 80 c1 fe 0f b6 c1 80 f9 03 b9 03 00 00 00 0f 42 c8 0f b6 c1 03 14 85 10 e3 48 00 ff e2 }
        // 14 instructions, picblockhash 0x80b1721018acec22
        $b1 = { 89 c8 ba 83 4b 04 00 c7 44 24 1c 00 00 00 00 c1 e8 09 f7 e2 c1 ea 07 83 fe 02 83 df 00 89 d0 83 d0 00 69 d2 00 ca 9a 3b 29 d1 89 44 24 18 89 4c 24 20 }
        // 11 instructions, picblockhash 0xf3a8f02a464b9b5d
        $b2 = { 80 c1 fe 8b 54 24 08 31 f6 bf 01 00 00 00 0f b6 c1 80 f9 03 b9 03 00 00 00 0f 42 c8 0f b6 c1 03 14 85 04 d4 48 00 ff e2 }
        // 9 instructions, picblockhash 0xa86d8fa10b00593e
        $b3 = { 55 89 e5 8b 45 08 c7 40 0c 5e d0 7d 16 c7 40 08 32 2b fe 37 c7 40 04 a5 88 32 22 c7 00 f4 79 bd 4c 5d c3 }
        // 9 instructions, picblockhash 0xc01c73c043c4c2df
        $b4 = { 55 89 e5 8b 45 08 c7 40 0c c3 98 2d 91 c7 40 08 4c 3e 59 81 c7 40 04 46 33 c0 94 c7 00 08 11 28 30 5d c3 }
        // 9 instructions, picblockhash 0x1782aa808652d88f
        $b5 = { 55 89 e5 8b 45 08 c7 40 0c e1 9a 0c f6 c7 40 08 08 69 c6 d9 c7 40 04 83 ce b5 93 c7 00 cb bb 83 d7 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_80_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.80.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.80.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 9 instructions, picblockhash 0xd908b75f06ca4add
        $b0 = { 55 89 e5 8b 45 08 c7 40 0c 20 c5 b6 25 c7 40 08 85 b1 5c 57 c7 40 04 b1 2b 06 62 c7 00 33 f4 0a fe 5d c3 }
        // 9 instructions, picblockhash 0x3200f750732dbd45
        $b1 = { 55 89 e5 57 56 8b 7d 08 8b 77 10 8b 06 85 c0 74 ?? }
        // 9 instructions, picblockhash 0xfd5f171b24ece45f
        $b2 = { 8b 45 c8 8b 08 89 45 f0 8b 40 04 89 45 ec 8b 00 89 4d e8 85 c0 74 ?? }
        // 9 instructions, picblockhash 0x4bedda42da81af70
        $b3 = { 55 89 e5 8b 45 08 c7 40 0c a7 5b c3 40 c7 40 08 53 8d ec 44 c7 40 04 6f 68 d2 1f c7 00 2c 89 13 ec 5d c3 }
        // 9 instructions, picblockhash 0x700cac96a94fdef5
        $b4 = { 55 89 e5 8b 45 08 c7 40 0c a3 38 cd 79 c7 40 08 98 f4 da a9 c7 40 04 15 0b 32 ca c7 00 92 34 d0 15 5d c3 }
        // 9 instructions, picblockhash 0x54805f8bd5c4d6dd
        $b5 = { 55 89 e5 8b 45 08 c7 40 0c 4a 06 18 9c c7 40 08 6b e9 fe 9a c7 40 04 c9 ce 89 55 c7 00 40 9f 26 97 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_81_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.81.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.81.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 276 instructions, picblockhash 0x5fba330043535d96
        $b0 = { 55 89 e5 53 57 56 83 ec 28 89 55 d8 8b 51 08 31 c0 31 db 3b 11 8b 51 18 0f 93 c0 0f 92 c3 89 c7 31 c0 3b 51 10 89 5d f0 0f 92 c0 8b 74 c1 10 8d 50 02 83 f0 03 89 75 dc 8b 34 c1 8b 5d dc 89 75 e4 89 fe 8b 3c f9 89 75 ec 89 7d e8 89 f7 8b 75 e4 3b 75 e8 89 fe 8b 7d f0 0f 42 f2 3b 1c f9 8b 5d f0 8b 7d ec 0f 42 f3 0f 42 da 0f 42 d7 89 5d f0 8b 5d e4 3b 5d e8 0f 42 d0 0f 43 f8 8b 04 d1 89 7d ec 8b 7d f0 3b 04 f1 89 f0 8b 5c f9 04 0f 42 c2 0f 42 d6 8b 34 f9 8b 7d 08 89 5f 04 89 37 89 75 dc 31 db f2 0f 10 04 c1 8b 45 ec f2 0f 11 47 08 f2 0f 10 04 d1 f2 0f 11 47 10 8b 14 c1 8b 44 c1 04 89 47 1c 89 57 18 89 55 e4 31 d2 8b 41 28 8b 71 38 3b 41 20 0f 93 c3 0f 92 c2 31 c0 3b 71 30 89 df 89 5d f0 0f 92 c0 8b 5c c1 30 8d 70 02 83 f0 03 89 5d e0 8b 5c c1 20 89 5d e8 8b 5c f9 20 8b 7d e8 89 5d ec 8b 5d f0 3b 7d ec 8b 7d e0 0f 42 de 3b 7c d1 20 8b 7d e8 0f 42 da 0f 42 d6 0f 42 75 f0 3b 7d ec 8b 7d f0 0f 42 f0 0f 43 f8 8b 44 f1 20 89 7d f0 8b 7c d1 20 8b 54 d1 24 3b 44 d9 20 89 d8 0f 42 c6 0f 42 f3 8b 5d 08 89 53 24 8b 55 08 31 db 3b 7d dc 89 7a 20 89 d7 0f 93 c3 f2 0f 10 44 c1 20 8b 45 f0 f2 0f 11 42 28 f2 0f 10 44 f1 20 89 de bb 00 00 00 00 0f 92 c3 f2 0f 11 42 30 8b 54 c1 20 8b 44 c1 24 8d 4f 20 0f 43 cf 89 47 3c 31 c0 3b 55 e4 89 57 38 8b 55 d8 f2 0f 10 01 b9 00 00 00 00 0f 93 c0 19 c9 89 4d ec 89 c1 f2 0f 11 02 c1 e0 03 c1 e1 05 f2 0f 10 44 0f 18 89 c1 f7 d9 f2 0f 11 42 38 89 da 8d 5c df 20 8b 54 d7 20 89 5d f0 8d 3c f7 89 7d e0 89 55 e8 8b 55 08 8b 5d e8 3b 1c f2 8b 55 d8 8b 75 08 bb 00 00 00 00 0f 42 7d f0 0f 92 c3 f2 0f 10 07 8b 7d ec f2 0f 11 42 08 8b 54 0e 38 b9 00 00 00 00 0f 93 c1 89 4d e8 8b 4c fe 18 be 00 00 00 00 39 ca 83 d6 ff 39 ca 89 75 dc be 00 00 00 00 19 f6 89 75 d4 8b 75 08 83 c6 38 29 c6 8b 45 08 39 ca 89 da 8d 4c f8 18 89 f0 8b 7d d8 0f 42 c1 89 4d e4 f2 0f 10 00 8b 45 f0 f2 0f 11 47 30 8d 0c d8 8b 14 d8 89 4d ec 8b 5d e0 8b 4d e8 31 c0 3b 14 cb 8d 14 cb 8b 5d dc 8b 4d d4 89 55 e0 0f 42 55 ec 0f 93 c0 89 45 d0 b8 00 00 00 00 0f 92 c0 89 45 cc 8b 45 e4 f2 0f 10 02 f2 0f 11 47 10 8b 3c c8 8b 14 de b8 00 00 00 00 39 fa 83 d0 ff 39 fa 8d 14 de 8b 7d d8 89 45 e8 8b 45 e4 89 55 dc 8d 04 c8 89 d1 0f 42 c8 89 45 f0 8b 45 ec f2 0f 10 01 8b 4d cc f2 0f 11 47 28 8d 14 c8 8b 34 c8 8b 4d d0 8b 45 e0 89 55 e4 ba 00 00 00 00 19 d2 31 db 3b 34 c8 8d 34 c8 8b 45 dc 8b 4d e8 89 75 ec 0f 42 75 e4 0f 93 c3 0f 92 45 e0 f2 0f 10 06 f2 0f 11 47 18 8b 7d f0 8b 34 c8 b9 00 00 00 00 8b 3c d7 39 fe 83 d1 ff 39 fe 89 4d d4 8b 4d ec 8d 34 d9 8b 4d e8 bb 00 00 00 00 8d 0c c8 8b 45 f0 89 cf 8d 14 d0 8b 45 d8 0f 42 fa 19 db f2 0f 10 07 8d 54 da 08 39 d6 f2 0f 11 40 20 75 ?? }
        // 63 instructions, picblockhash 0x1a72e8b7ef8df636
        $b1 = { 89 74 24 18 89 ce 89 4c 24 0c 89 c1 89 44 24 10 89 54 24 28 89 5c 24 14 89 fb 8b 06 3b 01 8b 46 04 1b 41 04 89 c8 0f 42 c6 89 d6 8b 12 0f 92 c1 f2 0f 10 00 f2 0f 10 48 08 f2 0f 10 50 10 f2 0f 10 58 18 0f 93 c0 0f b6 c9 3b 17 8b 56 04 1b 57 04 ba 00 00 00 00 0f 92 c4 83 d2 ff 84 e4 0f 45 f7 80 c4 ff bf 00 00 00 00 0f b6 c0 19 ff f2 0f 10 66 18 f2 0f 10 76 10 f2 0f 10 2e f2 0f 10 7e 08 8b 74 24 18 c1 e1 05 c1 e0 05 c1 e2 05 c1 e7 05 03 4c 24 0c 03 44 24 10 03 54 24 28 01 df 8b 5c 24 08 f2 0f 11 4e 08 f2 0f 11 56 10 f2 0f 11 5e 18 f2 0f 11 06 83 c6 20 f2 0f 11 63 18 f2 0f 11 73 10 f2 0f 11 7b 08 f2 0f 11 2b 83 c3 e0 89 5c 24 08 8b 5c 24 14 4b 0f 85 ?? ?? ?? ?? }
        // 48 instructions, picblockhash 0x13fbd3afbb12dc18
        $b2 = { 8b 4c 24 08 89 d0 8b 7c 24 3c 31 db 89 74 24 0c d1 e9 29 c8 89 f1 d1 e9 01 d1 01 d0 0f 92 c3 89 c6 89 1c 24 31 db 01 d1 0f 92 c3 f7 e7 0f af 74 24 34 89 44 24 04 8b 04 24 0f af df 01 f2 89 ce 0f af c7 0f af 74 24 34 01 d0 89 04 24 89 c8 f7 e7 01 f2 33 44 24 04 01 d3 ba 3f 00 00 00 33 1c 24 0f bd cb 83 f1 1f 0f bd c0 0f 44 c2 83 f0 1f 04 20 85 db 0f b6 c0 0f 45 c1 8b 4c 24 1c 89 44 24 28 83 f9 02 0f 82 ?? ?? ?? ?? }
        // 31 instructions, picblockhash 0xb7cdc37f300c696c
        $b3 = { f2 0f 10 41 10 8b 45 e4 f2 0f 11 40 10 f2 0f 10 01 f2 0f 10 49 08 f2 0f 11 48 08 f2 0f 11 00 f2 0f 10 47 10 f2 0f 11 40 28 f2 0f 10 07 f2 0f 10 4f 08 f2 0f 11 48 20 f2 0f 11 40 18 f2 0f 10 06 f2 0f 10 4e 08 f2 0f 11 40 30 f2 0f 11 48 38 f2 0f 10 46 10 f2 0f 11 40 40 f2 0f 10 43 10 f2 0f 11 40 58 f2 0f 10 03 f2 0f 10 4b 08 f2 0f 11 48 50 f2 0f 11 40 48 83 c4 10 5e 5f 5b 5d c3 }
        // 31 instructions, picblockhash 0x6104753580a63f98
        $b4 = { 8b 0e 8b 50 04 8b 38 89 4c 24 14 89 54 24 24 8b 4e 04 89 7c 24 08 39 7c 24 14 8b 54 24 24 89 df 89 cb 19 d3 8b 1f 0f 92 44 24 10 89 5c 24 0c 39 5c 24 14 8b 5f 04 19 d9 89 5c 24 14 8a 6c 24 10 8b 5c 24 0c 0f 92 c1 30 e9 39 5c 24 08 1b 54 24 14 0f 92 c2 30 ea 0f 45 c7 84 c9 0f 45 c6 eb ?? }
        // 28 instructions, picblockhash 0x1fe84c4fdbedd66d
        $b5 = { 3b 11 f2 0f 10 01 8d 70 f8 0f 43 f3 f2 0f 11 04 fe 83 df ff 3b 51 08 f2 0f 10 41 08 8d 70 f0 0f 43 f3 f2 0f 11 04 fe 83 df ff 3b 51 10 f2 0f 10 41 10 8d 70 e8 0f 43 f3 f2 0f 11 04 fe 83 df ff 83 c0 e0 3b 51 18 f3 0f 7e 41 18 89 c6 0f 43 f3 66 0f d6 04 fe 83 df ff 83 c1 20 3b 4d e8 72 ?? }
    condition:
        3 of them
}

rule rustc_std_1_82_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.82.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.82.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 30 instructions, picblockhash 0x5953a03cd5deb54d
        $b0 = { 55 89 e5 53 57 56 83 e4 f8 81 ec b8 00 00 00 89 54 24 0c 89 4c 24 08 f2 0f 11 44 24 30 ba 00 00 10 00 8b 5c 24 34 8b 4c 24 30 8d 7a ff 89 de 89 d8 21 df 89 1c 24 c1 ee 14 0f a4 c8 01 8d 9f 00 00 10 00 81 e6 ff 07 00 00 25 ff ff 1f 00 85 f6 0f 44 d8 89 d8 8d 1c 09 0f 45 d9 66 0f 2e c0 0f 8a ?? ?? ?? ?? }
        // 19 instructions, picblockhash 0x9816ad4e2508cb95
        $b1 = { 0f b6 c3 80 fb 03 b9 03 00 00 00 ba 01 00 00 00 bf 57 5e 4c 00 0f 42 c8 8b 04 24 89 c6 c1 ee 1f 85 c0 b8 56 5e 4c 00 0f 48 d0 0f 48 f8 80 7c 24 0c 00 b8 01 00 00 00 0f 44 fa 0f 45 f0 80 f9 01 74 ?? }
        // 11 instructions, picblockhash 0x756c877b1c973d35
        $b2 = { 8d 5c 24 5c 48 41 66 c7 44 24 44 02 00 c7 44 24 48 f8 5d 4c 00 c7 44 24 4c 01 00 00 00 66 c7 44 24 50 02 00 89 4c 24 54 89 44 24 58 89 1c 24 b8 03 00 00 00 }
        // 11 instructions, picblockhash 0x4d727dac0126dcb9
        $b3 = { 8d 43 01 8d 14 1b bf 04 00 00 00 39 c2 0f 47 c2 ba 68 00 00 00 83 f8 05 0f 43 f8 89 f8 f7 e2 70 ?? }
        // 9 instructions, picblockhash 0xb7d5267e6a978e4c
        $b4 = { 55 89 e5 8b 45 08 c7 40 0c 0c 33 72 d1 c7 40 08 bd 34 b5 eb c7 40 04 a1 cf c5 90 c7 00 d8 af 67 ef 5d c3 }
        // 9 instructions, picblockhash 0xbdee59b7d46f2cd5
        $b5 = { 55 89 e5 8b 45 08 c7 40 0c 53 82 d0 7d c7 40 08 3f 7e 3c 8e c7 40 04 a4 51 d3 b3 c7 00 92 e9 f4 f4 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_84_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.84.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.84.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 33 instructions, picblockhash 0x20d11d81ce38a9a7
        $b0 = { 8b 45 e4 89 55 f0 89 75 d0 8d 88 d0 7e 4c 00 8b 41 08 8b 49 0c 89 45 e4 f7 e7 89 c8 89 4d ec 89 55 d4 f7 e7 89 f7 89 c1 8b 45 e4 89 d6 03 4d d4 83 d6 00 f7 e7 01 c8 8b 45 ec 89 d7 11 f7 0f 92 c1 0f b6 c9 f7 65 d0 01 f8 11 ca 01 45 d8 11 55 e0 8b 55 f0 83 d3 00 83 d2 00 }
        // 11 instructions, picblockhash 0x0a0e2771d66ea9f6
        $b1 = { 6a 00 e8 ?? ?? ?? ?? 6a 00 89 75 ec 56 53 ff 75 e8 e8 ?? ?? ?? ?? 89 c6 85 c0 75 ?? }
        // 10 instructions, picblockhash 0xa78207fd16da5a21
        $b2 = { 89 45 dc 8d 45 d8 8d 4d e4 ba 04 00 00 00 50 53 e8 ?? ?? ?? ?? 83 c4 08 83 7d e4 01 74 ?? }
        // 10 instructions, picblockhash 0x33a39275e439334f
        $b3 = { 89 45 dc 8d 45 d8 8d 4d e4 ba 08 00 00 00 50 53 e8 ?? ?? ?? ?? 83 c4 08 83 7d e4 01 74 ?? }
        // 8 instructions, picblockhash 0xeb2bf578288ee3ba
        $b4 = { 8b 4f 04 8d 14 f6 8d 14 52 01 f2 89 4d d8 b9 04 00 00 00 89 55 e0 eb ?? }
        // 7 instructions, picblockhash 0xd54f824dd646b529
        $b5 = { 89 55 e8 83 ea 03 bb 00 00 00 00 0f 42 d3 8d 14 d6 39 d1 73 ?? }
    condition:
        3 of them
}

rule rustc_std_1_85_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.85.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.85.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 31 instructions, picblockhash 0xc2077b505569ddcf
        $b0 = { 55 89 e5 57 56 83 ec 30 8b 32 8b 7a 04 8b 52 08 8b 45 08 c7 45 c8 7c a4 4b 00 c7 45 cc 04 00 00 00 c7 45 d8 00 00 00 00 89 75 e0 c7 45 e4 c0 5a 41 00 89 7d e8 c7 45 ec e0 5a 41 00 89 55 f0 8d 55 e0 c7 45 f4 c0 5a 41 00 89 55 d0 8d 55 c8 c7 45 d4 03 00 00 00 52 50 51 ff 55 0c 83 c4 3c 5e 5f 5d c3 }
        // 15 instructions, picblockhash 0xbab1a326147df6c4
        $b1 = { 55 89 e5 53 57 56 83 ec 10 8b 45 08 8b 00 89 c1 89 45 e4 f7 d9 0f 48 c8 b8 0a 00 00 00 81 f9 10 27 00 00 0f 82 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0x883a2c93a5113f93
        $b2 = { 89 55 dc 89 da 8d 5d d8 8d 4d e4 53 50 e8 ?? ?? ?? ?? 83 c4 08 83 7d e4 01 74 ?? }
        // 10 instructions, picblockhash 0x7004a1947e268676
        $b3 = { 55 89 e5 53 57 56 83 ec 1c 89 d6 c7 45 f0 00 00 00 00 03 75 08 72 ?? }
        // 9 instructions, picblockhash 0xffeeb5fa1d4c2871
        $b4 = { 55 89 e5 53 57 56 83 ec 18 8b 4d 10 85 c9 0f 84 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0x221f168919de0424
        $b5 = { 8b 46 20 6a 02 68 f7 70 4c 00 ff 76 1c ff 50 0c 83 c4 0c 84 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_86_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.86.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.86.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 34 instructions, picblockhash 0x20671a9f78f78f01
        $b0 = { 8b 45 d0 89 5d f0 47 31 d2 48 8b 5d f0 8b 75 a4 8b 4d a0 01 de 2b 75 9c 89 71 08 8b 4d ec 8b 75 e0 c7 01 00 00 00 00 89 59 04 89 51 08 8b 55 b0 89 51 0c 8b 55 cc 89 51 14 8b 55 c8 89 51 10 89 79 18 89 41 1c 8b 45 e8 8b 55 ac 88 41 20 0f b6 45 e7 88 41 21 8b 45 a8 66 89 41 22 89 71 24 89 51 28 e9 ?? ?? ?? ?? }
        // 22 instructions, picblockhash 0x1c3b3281d29334f5
        $b1 = { 83 c6 02 83 c0 fe 83 7d ec f0 89 4d ec 89 75 f0 89 c6 0f 93 c0 00 c9 c0 e0 03 02 45 e4 04 08 0f b6 c0 f6 f1 0f b6 c4 28 c1 84 c0 0f b6 c1 b9 00 00 00 00 0f 44 c1 0f b6 c0 29 c6 73 ?? }
        // 19 instructions, picblockhash 0x679574c25e5ea751
        $b2 = { 8b 4d f0 89 4d d8 0f b7 55 d9 8b 4d d1 8b 75 d5 66 89 55 ca 0f b6 55 db 66 89 4d e8 88 55 cc 89 4d c2 89 75 c6 0f a4 ce 08 b1 13 0f b6 55 c4 8b 5d c9 88 55 ea 89 da c1 ea 08 e9 ?? ?? ?? ?? }
        // 17 instructions, picblockhash 0xb38e6a3047ea43ad
        $b3 = { 89 7d dc c7 45 f0 13 00 00 00 0f b6 45 df 8b 75 d9 8b 4d d5 88 45 bf 0f b7 45 dd 89 f2 89 4d e8 0f a4 ca 18 66 89 45 bd 89 75 b9 0f a4 ce 08 8b 4d ec 8b 45 bc 89 c7 c1 ef 08 }
        // 16 instructions, picblockhash 0xd666cc26f6a064c5
        $b4 = { 0f b6 82 4c 01 00 00 0f b7 ba 4d 01 00 00 0f b6 b2 4b 01 00 00 0f b7 8a 49 01 00 00 89 44 24 08 0f b6 82 4f 01 00 00 c1 e7 08 c1 e1 08 c1 e6 18 09 ce 8b 8a 50 01 00 00 c1 e0 18 09 f8 8b ba 54 01 00 00 0b 44 24 08 e9 ?? ?? ?? ?? }
        // 15 instructions, picblockhash 0x06ae09ee51c9f4e4
        $b5 = { 8b 4d f0 01 c1 8b 45 ec 88 07 0f b6 45 e4 88 47 01 66 89 57 02 89 4f 04 8b 55 08 8b 4d dc 89 77 08 89 57 0c 89 5f 10 89 4f 14 e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_87_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.87.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.87.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 33 instructions, picblockhash 0x52401b7474424e13
        $b0 = { 89 0c 24 89 d1 89 5c 24 08 31 c0 8b 74 24 08 8b 5c 24 50 2b 74 24 04 01 de 89 71 08 8b 4c 24 4c 8b 74 24 38 c7 01 00 00 00 00 89 59 04 89 41 08 8b 44 24 40 89 41 0c 8b 44 24 28 89 51 14 8b 14 24 89 41 10 8b 44 24 10 89 41 18 8b 44 24 14 89 41 1c 89 f8 88 41 20 0f b6 44 24 0c 88 41 21 8b 44 24 48 66 89 41 22 89 71 24 89 51 28 e9 ?? ?? ?? ?? }
        // 22 instructions, picblockhash 0x868ec70bdfc04882
        $b1 = { 8b 45 f0 89 45 cd 0f b7 55 ce 8b 45 c6 8b 75 ca 66 89 55 d9 0f b6 55 d0 66 89 45 e4 88 55 db 89 75 d5 89 45 d1 c7 45 dc 00 00 00 00 0f a4 c6 08 b0 13 8b 5d d8 0f b6 55 d3 89 f7 89 de 88 55 e6 31 d2 c1 ee 08 e9 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0xe68f748c4dfb195f
        $b2 = { 89 74 24 34 b3 13 0f b6 44 24 37 8b 7c 24 2d 8b 74 24 31 88 44 24 22 0f b7 44 24 35 89 7c 24 04 66 89 44 24 20 89 74 24 1c 89 7c 24 18 c7 44 24 23 00 00 00 00 0f a4 fe 08 c1 ef 08 8b 44 24 1f 89 74 24 0c 89 c1 c1 e9 08 89 0c 24 e9 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0xb2b32a7d8d86f704
        $b3 = { 89 75 f0 89 4d e0 8b 08 8b 70 04 8b 58 08 8b 40 0c 8b 7a 0c 89 55 e4 89 4d c4 89 75 c8 89 5d cc 89 45 ec 89 45 d0 8b 42 08 89 7d d4 a9 00 00 00 01 89 45 dc 75 ?? }
        // 16 instructions, picblockhash 0xc57717abc29eb626
        $b4 = { 8b 45 f0 0f b6 55 dc f2 0f 10 00 f2 0f 10 48 08 89 70 08 89 48 0c 89 c1 89 c6 f2 0f 11 4d d0 f2 0f 11 45 c8 e8 ?? ?? ?? ?? f2 0f 10 45 c8 f2 0f 10 4d d0 f2 0f 11 06 f2 0f 11 4e 08 eb ?? }
        // 15 instructions, picblockhash 0x650bb0419447f238
        $b5 = { 01 c6 8b 45 f0 0f b6 5d ef 88 01 88 59 01 66 89 51 02 8b 55 08 89 71 04 89 79 08 8b 75 e8 89 51 0c 8b 55 e0 89 71 10 89 51 14 e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_92_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.92.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.92.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
        provisional = "true"
        provisional_reason = "mined from partial profile cells"
    strings:
        // 60 instructions, picblockhash 0x4c85368027df407d
        $b0 = { 8d 4c 0b 58 8d 53 58 89 55 dc 83 c1 0c 8d 54 fb 08 89 4d d4 8b 4a f8 89 4d cc 8b 4a fc 89 4d d0 8d 4f 01 89 4d e4 8d 0c f5 00 00 00 00 51 52 50 89 7d e0 89 c7 89 45 d8 e8 ?? ?? ?? ?? 83 c4 0c 6b 4d e4 68 83 c7 58 6b d6 68 03 4d dc 52 51 57 e8 ?? ?? ?? ?? 83 c4 0c 8b 45 e0 8b 55 c4 8b 75 d4 b9 17 00 00 00 66 89 83 d6 04 00 00 8d 7a 14 f3 a5 8b 45 d0 8b 4d d8 89 42 04 8b 45 cc 89 02 8b 45 ec 89 42 08 8b 45 f0 89 42 0c 8b 45 e8 89 42 10 8b 45 c8 89 5a 70 8b 40 04 89 42 74 89 4a 78 c7 42 7c 00 00 00 00 83 c4 30 5e 5f 5b 5d c3 }
        // 24 instructions, picblockhash 0x0c5e9062b9de30d2
        $b1 = { 55 89 e5 57 56 50 8b 7d 08 8b 77 04 6a 01 56 e8 ?? ?? ?? ?? 89 7d f4 8d 4d f4 e8 ?? ?? ?? ?? 6a 00 56 e8 ?? ?? ?? ?? a1 ?? ?? ?? ?? 0f b6 00 a1 ?? ?? ?? ?? 83 c4 04 5e 5f 5d c3 }
        // 23 instructions, picblockhash 0x6012dc6b498a18d5
        $b2 = { 55 89 e5 53 57 56 83 ec 40 8b 4d 08 8b 45 0c 8b 71 04 8b 59 08 8b 08 8b 40 04 8b 78 0c 89 45 dc 6a 01 68 38 72 46 00 89 4d ec 51 ff d7 83 c4 0c b1 01 84 c0 0f 85 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0x9372ec6fdad813ce
        $b3 = { 8b 45 a0 c7 85 78 ff ff ff a0 99 46 00 c7 85 7c ff ff ff e0 e8 40 00 8b 4d a4 c7 45 9c a8 99 46 00 c7 45 a0 02 00 00 00 c7 45 ac 00 00 00 00 89 85 44 ff ff ff 8d 85 44 ff ff ff 89 8d 48 ff ff ff 89 45 80 8d 85 78 ff ff ff c7 45 84 c0 c7 41 00 89 45 a4 8b 45 98 c7 45 a8 02 00 00 00 8b 50 04 8b 08 56 8b 75 f0 e8 ?? ?? ?? ?? 83 c4 04 e9 ?? ?? ?? ?? }
        // 22 instructions, picblockhash 0x1bdb257b31a36c01
        $b4 = { 31 c0 89 d7 8d b4 24 e4 00 00 00 40 83 c7 64 66 89 82 d6 04 00 00 89 0a 8b 4c 24 0c 89 4a 04 8b 4c 24 14 89 4a 58 8b 4c 24 1c 89 4a 5c 8b 4c 24 08 89 4a 60 b9 17 00 00 00 f3 a5 8b 4c 24 18 89 8a dc 04 00 00 89 91 d0 04 00 00 66 89 81 d4 04 00 00 eb ?? }
        // 22 instructions, picblockhash 0x0800bab0a24fdc31
        $b5 = { 8b 00 8b 09 8d 94 24 44 01 00 00 89 0a 89 42 04 89 7a 08 8d 4c 24 24 56 ff 74 24 08 ff 74 24 14 e8 ?? ?? ?? ?? 83 c4 0c 8d 74 24 64 8d bc 24 50 01 00 00 b9 19 00 00 00 8b 46 f8 8b 56 f4 89 44 24 0c 8b 46 fc f3 a5 83 f8 02 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_93_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.93.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.93.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
        provisional = "true"
        provisional_reason = "mined from partial profile cells"
    strings:
        // 42 instructions, picblockhash 0x5ce216217e0c319c
        $b0 = { 8b 45 b4 bf ff ff ff ff 83 f8 40 88 c1 0f 92 c6 80 7d f0 40 0f 93 c2 d3 e7 a8 20 b8 00 00 00 00 0f 45 f8 84 d6 0f 44 f8 8b 45 b8 09 7d ec bf ff ff ff ff 83 f8 40 88 c1 0f 92 c6 80 7d dc 40 0f 93 c2 d3 e7 a8 20 b8 00 00 00 00 88 d9 0f 45 f8 84 d6 0f 44 f8 09 7d e4 83 fb 40 bf ff ff ff ff 0f 92 c0 80 fd 40 0f 93 c2 d3 e7 f6 c3 20 bb 00 00 00 00 0f 45 fb 84 d0 0f 44 fb 09 7d e0 e9 ?? ?? ?? ?? }
        // 32 instructions, picblockhash 0x9ffebef775bfed1d
        $b1 = { 0f b6 fa 8b 4c 24 1c 8b 54 24 20 89 fb 29 c3 8b 44 24 44 43 89 5c 24 54 21 c1 89 4c 24 04 89 d1 23 4c 24 38 89 4c 24 10 8b 4c 24 30 89 cb 2b 5c 24 24 1b 4c 24 0c 01 d3 13 4c 24 1c 83 c3 01 89 5c 24 18 83 d1 00 f7 df 89 4c 24 30 21 c1 89 7c 24 2c 89 4c 24 0c 89 d9 bb 01 00 00 00 23 4c 24 38 89 4c 24 24 0f 1f 80 00 00 00 00 }
        // 22 instructions, picblockhash 0xe5a3e4ccc7e9b027
        $b2 = { 01 f2 89 75 b0 8d 45 a8 8d 4d b0 89 55 b4 8d 55 e8 89 45 c0 c7 45 c4 d0 2a 41 00 89 55 c8 c7 45 cc 80 cb 40 00 89 4d d0 8d 55 ec 8d 4d b8 c7 45 d4 a0 e0 40 00 89 55 d8 c7 45 dc 80 e0 40 00 89 4d e0 c7 45 e4 80 e0 40 00 8d 55 c0 b9 c9 f0 45 00 ff 75 10 e8 ?? ?? ?? ?? }
        // 22 instructions, picblockhash 0x43075f73e10ffab1
        $b3 = { 55 89 e5 53 57 56 83 ec 28 8b 4d 08 8b 45 0c 8b 71 04 8b 59 08 8b 08 8b 40 04 8b 78 10 89 45 dc 6a 22 89 4d ec 51 ff d7 83 c4 08 b1 01 84 c0 0f 85 ?? ?? ?? ?? }
        // 22 instructions, picblockhash 0xc0f83fff4165b96e
        $b4 = { 55 89 e5 53 57 56 83 e4 f8 b8 18 10 00 00 e8 ?? ?? ?? ?? 89 d6 89 d0 bb 90 d0 03 00 bf 30 00 00 00 d1 ee 29 f0 81 fa 90 d0 03 00 0f 42 da 39 c3 0f 46 d8 83 fb 31 0f 43 fb 81 fb 81 00 00 00 73 ?? }
        // 20 instructions, picblockhash 0x29ff28778c403f46
        $b5 = { 89 45 e4 0f b6 06 46 ba 00 00 00 00 88 45 dc 24 7f 0f b6 d8 31 c0 0f a5 d8 d3 e3 f6 c1 20 0f 45 c3 0f 45 da 0f b6 55 dc 83 c1 07 09 c7 8b 45 e4 09 d8 84 d2 78 ?? }
    condition:
        3 of them
}

rule rustc_std_1_94_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.94.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.94.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
        provisional = "true"
        provisional_reason = "mined from partial profile cells"
    strings:
        // 197 instructions, picblockhash 0x9711127ded708212
        $b0 = { 8b 47 20 8b 4f 24 8b 77 54 3b 47 08 8b 44 24 04 1b 4f 0c 8b 4c 24 04 8b 79 50 8d 48 30 8b 44 24 04 0f 93 44 24 0c 0f 92 44 24 08 8d 50 48 8b 44 24 04 3b 78 38 8b 7c 24 04 1b 77 3c 0f b6 74 24 08 8b 7c 24 04 8d 04 76 89 44 24 08 0f b6 44 24 0c 8d 34 40 89 c8 0f 42 c2 0f 42 d1 8b 4a 08 89 54 24 10 3b 4c f7 08 8b 4a 0c 8b 7c 24 04 8b 54 24 08 1b 4c f7 0c 8b 4c 24 04 8b 78 08 8d 34 f1 8b 4c 24 04 0f 92 44 24 0c 89 74 24 20 0f 42 f0 3b 7c d1 08 8b 78 0c 8b 4c 24 04 1b 7c d1 0c 8b 4c 24 04 8d 3c d1 8b 4c 24 20 8b 54 24 10 0f 42 f7 0f 42 f8 f2 0f 10 47 10 f2 0f 10 4f 08 0f 42 c1 80 7c 24 0c 00 f2 0f 11 43 10 f2 0f 10 07 f2 0f 11 4b 08 8b 7c 24 04 0f 44 ca 80 7c 24 0c 00 f2 0f 10 71 08 f2 0f 10 49 10 f2 0f 11 03 0f 45 c2 8b 50 08 3b 56 08 8b 50 0c 1b 56 0c 89 f2 0f 42 d0 0f 42 c6 8b 74 24 04 f2 0f 10 42 10 f2 0f 10 38 f2 0f 10 50 08 f2 0f 10 60 10 8b 44 24 14 f2 0f 10 1a f2 0f 10 6a 08 8b 54 24 04 f2 0f 11 43 28 f2 0f 10 01 8b 4c 24 04 8d 04 c5 00 00 00 00 f2 0f 11 6b 20 f2 0f 11 5b 18 f2 0f 11 7b 30 f2 0f 11 53 38 f2 0f 11 63 40 f2 0f 11 73 50 f2 0f 11 4b 58 8d 04 40 8b 54 02 24 89 44 24 28 8b 4c 01 20 f2 0f 11 43 48 3b 4c 06 08 8b 74 24 04 8b 4c 24 04 1b 54 01 0c 8b 4c 24 04 8b 74 06 50 0f 93 c6 0f 92 44 24 10 3b 74 07 38 8b 4c 01 54 8b 74 24 04 1b 4c 06 3c 8b 4c 24 04 8d 74 01 48 8b 4c 24 04 8d 7c 01 30 8b 44 24 28 89 f9 0f 42 ce 0f 42 f7 0f b6 fe 8d 14 7f 89 74 24 20 89 54 24 08 8b 54 24 04 8b 7c 24 08 01 d0 8b 56 08 89 44 24 0c 8b 44 24 0c 3b 54 f8 08 8b 56 0c 8b 74 24 08 8b 7c 24 0c 8b 44 24 28 1b 54 f7 0c 0f b6 54 24 10 8d 14 52 0f 92 44 24 1c 89 54 24 10 8d 14 f7 8b 71 08 89 54 24 08 0f 42 d1 8b 7c 24 10 89 54 24 24 8b 54 24 0c 3b 74 fa 08 8b 71 0c 8b 7c 24 10 8b 54 24 0c 1b 74 fa 0c 8b 74 24 10 8b 54 24 0c 8d 3c f2 8b 54 24 24 8b 74 24 08 0f 42 d7 0f 42 f9 0f 42 ce 80 7c 24 1c 00 f2 0f 10 3f f2 0f 10 5f 08 f2 0f 10 6f 10 8b 7c 24 04 0f 44 74 24 20 80 7c 24 1c 00 f2 0f 11 3c 03 f2 0f 11 5c 03 08 f2 0f 11 6c 03 10 0f 45 4c 24 20 89 74 24 08 8b 71 08 3b 72 08 8b 71 0c 1b 72 0c 89 d6 0f 42 f1 0f 42 ca 8b 54 24 08 f2 0f 10 36 f2 0f 10 56 08 f2 0f 10 66 10 f2 0f 10 01 f2 0f 10 49 08 f2 0f 10 79 10 8b 4c 24 14 f2 0f 10 1a f2 0f 10 6a 08 f2 0f 11 74 03 18 f2 0f 10 72 10 f2 0f 11 54 03 20 f2 0f 11 64 03 28 f2 0f 11 44 03 30 f2 0f 11 4c 03 38 f2 0f 11 7c 03 40 f2 0f 11 5c 03 48 f2 0f 11 6c 03 50 f2 0f 11 74 03 58 b8 04 00 00 00 e9 ?? ?? ?? ?? }
        // 193 instructions, picblockhash 0xc93c2c584d940414
        $b1 = { 8b 46 28 8b 4e 2c 8b 56 6c 89 f7 3b 46 08 1b 4e 0c 8b 76 68 0f 93 c0 0f 92 c1 3b 77 48 1b 57 4c 0f b6 d1 0f b6 c8 0f 93 c3 0f 92 c4 c1 e1 05 c1 e2 05 0f b6 db 0f b6 c4 c1 e3 05 c1 e0 05 8b 74 1f 48 89 5c 24 04 3b 74 0f 08 8b 74 1f 4c 8b 5c 07 48 1b 74 0f 0c 8d 34 0f 8d 4c 07 40 8b 44 07 4c 89 74 24 08 0f 42 f1 0f 92 44 24 10 3b 5c 17 08 8b 5c 24 08 1b 44 17 0c 8b 44 24 04 8d 14 17 8d 44 07 40 0f 42 f2 0f 42 d1 0f 42 cb 89 44 24 04 0f b6 44 24 10 f2 0f 10 42 18 f2 0f 10 4a 08 84 c0 0f 44 5c 24 04 84 c0 0f 45 4c 24 04 f2 0f 10 53 10 f2 0f 10 63 18 8b 41 08 3b 46 08 8b 41 0c 1b 46 0c 89 f0 0f 42 c1 0f 42 ce 8b 75 08 f2 0f 10 59 18 f2 0f 10 69 10 f2 0f 10 31 f2 0f 10 79 08 8b 4c 24 0c f2 0f 11 46 18 f2 0f 10 42 10 c1 e1 05 f2 0f 11 46 10 f2 0f 10 02 8b 55 08 8b 74 0f 6c f2 0f 11 02 f2 0f 10 40 18 f2 0f 11 4a 08 f2 0f 10 48 08 f2 0f 11 42 38 f2 0f 10 40 10 f2 0f 11 42 30 f2 0f 10 00 8b 45 08 8b 54 0f 2c f2 0f 11 48 28 f2 0f 11 40 20 8b 44 0f 28 f2 0f 10 03 f2 0f 10 4b 08 3b 44 0f 08 89 f8 1b 54 0f 0c 8b 7c 0f 68 0f 93 c6 0f 92 c2 3b 7c 08 48 1b 74 08 4c 0f b6 f2 8d 04 08 0f b6 d6 0f 93 c7 0f 92 c3 c1 e6 05 c1 e2 05 89 74 24 10 0f b6 f3 0f b6 df c1 e3 05 c1 e6 05 8b 7c 03 48 89 5c 24 1c 3b 7c 02 08 8b 7c 03 4c 8b 5c 06 48 1b 7c 02 0c 8d 3c 10 8d 54 06 40 8b 74 06 4c 89 7c 24 04 0f 42 fa 0f 92 44 24 08 89 7c 24 24 8b 7c 24 10 3b 5c 07 08 8b 7c 24 10 8b 5d 08 1b 74 07 0c 8b 74 24 10 8b 7c 24 1c f2 0f 11 5b 58 f2 0f 11 6b 50 f2 0f 11 7b 48 f2 0f 11 73 40 f2 0f 11 43 60 f2 0f 11 4b 68 f2 0f 11 53 70 f2 0f 11 63 78 8d 34 30 8d 44 07 40 8b 7c 24 24 89 44 24 10 8b 44 24 04 0f 42 fe 0f 42 f2 0f 42 d0 80 7c 24 08 00 f2 0f 10 7e 18 f2 0f 10 1e f2 0f 10 6e 08 f2 0f 10 76 10 0f 44 44 24 10 80 7c 24 08 00 f2 0f 11 7c 0b 18 f2 0f 11 1c 0b f2 0f 11 6c 0b 08 f2 0f 11 74 0b 10 0f 45 54 24 10 89 44 24 04 8b 42 08 3b 47 08 8b 42 0c 1b 47 0c 89 f8 0f 42 c2 0f 42 d7 f2 0f 10 00 f2 0f 10 48 08 f2 0f 10 60 10 f2 0f 10 12 f2 0f 10 5a 08 f2 0f 10 6a 10 f2 0f 10 72 18 f2 0f 11 44 24 10 f2 0f 10 40 18 8b 44 24 04 f2 0f 11 4c 0b 28 f2 0f 11 64 0b 30 f2 0f 10 7c 24 10 f2 0f 11 44 0b 38 f2 0f 10 00 f2 0f 10 48 08 f2 0f 10 60 10 f2 0f 11 7c 0b 20 f2 0f 10 78 18 f2 0f 11 54 0b 40 f2 0f 11 5c 0b 48 f2 0f 11 6c 0b 50 f2 0f 11 74 0b 58 b8 04 00 00 00 f2 0f 11 44 0b 60 f2 0f 11 4c 0b 68 f2 0f 11 64 0b 70 f2 0f 11 7c 0b 78 8b 4c 24 0c e9 ?? ?? ?? ?? }
        // 171 instructions, picblockhash 0x38138574ea8b4eb8
        $b2 = { 8b 43 18 8b 4b 1c 8b 7b 48 8b 73 4c 8d 53 48 3b 03 1b 4b 04 8d 4b 30 0f 93 c0 0f 92 c4 3b 7b 30 1b 73 34 0f b6 f4 0f b6 c0 8d 34 76 89 74 24 10 8d 34 40 89 c8 0f 42 c2 0f 42 d1 8b 0a 8b 38 3b 0c f3 8b 4a 04 1b 4c f3 04 8b 4c 24 10 8d 34 f3 89 74 24 04 0f 42 f0 0f 92 04 24 3b 3c cb 8b 78 04 1b 7c cb 04 8d 3c cb 8b 4c 24 04 0f 42 f7 0f 42 f8 0f 42 c1 80 3c 24 00 f2 0f 10 47 10 f2 0f 10 4f 08 0f 44 ca 80 3c 24 00 f2 0f 10 71 08 0f 45 c2 8b 10 3b 16 8b 50 04 1b 56 04 89 f2 0f 42 d0 0f 42 c6 8b 75 08 f2 0f 10 38 f2 0f 10 50 08 f2 0f 10 60 10 8b 44 24 14 f2 0f 10 1a f2 0f 10 6a 08 f2 0f 11 46 10 f2 0f 10 07 f2 0f 11 4e 08 f2 0f 10 49 10 8d 04 c5 00 00 00 00 f2 0f 11 06 f2 0f 10 42 10 f2 0f 11 46 28 f2 0f 10 01 8d 0c 40 8b 44 0b 18 8b 54 0b 1c 8d 7c 0b 30 8d 74 0b 48 3b 04 0b 8b 44 0b 48 1b 54 0b 04 0f 93 c6 0f 92 44 24 04 3b 44 0b 30 8b 44 0b 4c 1b 44 0b 34 89 f8 0f 42 c6 0f 42 f7 0f b6 fe 8d 14 7f 89 74 24 10 8b 36 8d 3c 0b 89 14 24 89 7c 24 0c 8b 14 24 3b 34 d7 8b 54 24 10 8b 72 04 8b 14 24 1b 74 d7 04 0f b6 74 24 04 8d 14 d7 89 14 24 8d 34 76 0f 42 d0 0f 92 44 24 18 89 74 24 04 89 54 24 1c 8b 30 8b 54 24 0c 8b 7c 24 04 3b 34 fa 8b 70 04 8b 7c 24 04 8b 54 24 0c 1b 74 fa 04 8b 74 24 04 8b 54 24 0c 8d 3c f2 8b 54 24 1c 8b 34 24 0f 42 d7 0f 42 f8 0f 42 c6 80 7c 24 18 00 0f 44 74 24 10 80 7c 24 18 00 0f 45 44 24 10 89 34 24 8b 30 3b 32 8b 70 04 1b 72 04 89 d6 0f 42 f0 0f 42 c2 8b 55 08 f2 0f 11 6a 20 f2 0f 11 5a 18 f2 0f 11 7a 30 f2 0f 11 52 38 f2 0f 11 62 40 f2 0f 11 72 50 8b 55 08 f2 0f 10 3f f2 0f 10 5f 08 f2 0f 10 6f 10 f2 0f 10 36 f2 0f 10 56 08 f2 0f 10 66 10 f2 0f 11 42 48 f2 0f 11 4a 58 f2 0f 11 3c 0a f2 0f 10 00 f2 0f 10 48 08 f2 0f 10 78 10 8b 04 24 f2 0f 11 5c 0a 08 f2 0f 11 6c 0a 10 f2 0f 11 74 0a 18 f2 0f 11 54 0a 20 f2 0f 11 64 0a 28 f2 0f 10 18 f2 0f 10 68 08 f2 0f 10 70 10 f2 0f 11 44 0a 30 f2 0f 11 4c 0a 38 f2 0f 11 7c 0a 40 b8 04 00 00 00 f2 0f 11 5c 0a 48 f2 0f 11 6c 0a 50 f2 0f 11 74 0a 58 8b 4c 24 14 e9 ?? ?? ?? ?? }
        // 136 instructions, picblockhash 0x0fcb62a3eabb3f89
        $b3 = { 8b 74 24 14 8b 5c 24 30 31 c0 0f a5 de d3 e3 f6 c1 20 0f 45 f3 0f 45 d8 c1 e2 04 8b ba 10 f9 45 00 89 d1 89 54 24 08 89 f8 89 7c 24 20 f7 e3 8b 81 14 f9 45 00 89 54 24 14 89 44 24 04 f7 e3 89 c3 89 d1 89 f8 03 5c 24 14 83 d1 00 f7 e6 01 d8 89 d7 89 c3 8b 44 24 04 11 cf 0f 92 c1 f7 e6 01 f8 89 44 24 38 0f b6 c1 8b 4c 24 24 11 c2 8b 44 24 08 c1 eb 1f 89 5c 24 28 8b 5c 24 20 89 54 24 1c 0f b7 80 18 f9 45 00 66 03 44 24 0c 89 44 24 14 89 d8 f7 e1 8b 44 24 04 89 54 24 0c f7 e1 89 c6 89 d7 89 d8 03 74 24 0c 83 d7 00 f7 64 24 18 89 c1 89 d3 01 f1 8b 74 24 04 11 fb 8b 7c 24 20 0f 92 44 24 0c 89 f0 f7 64 24 18 01 d8 89 44 24 24 0f b6 44 24 0c 11 c2 c1 f9 1f 89 f8 89 4c 24 30 8b 4c 24 2c 89 54 24 0c f7 e1 89 f0 89 54 24 18 f7 e1 89 c6 89 d3 89 f8 03 74 24 18 83 d3 00 f7 64 24 10 89 c7 8b 44 24 04 89 d1 01 f7 8b 74 24 28 11 d9 8b 5c 24 1c 0f 92 44 24 18 f7 64 24 10 01 c8 0f b6 4c 24 18 11 ca c1 ef 1f 8b 4c 24 14 01 c7 83 d2 00 03 74 24 38 89 7c 24 5c 89 54 24 58 ba 01 00 00 00 83 d3 00 83 c6 01 83 d3 00 f7 d9 89 f0 89 74 24 28 31 ff 83 e1 3f 89 de 89 5c 24 1c 0f ad d8 89 cb 0f a5 d7 d3 ee d3 e2 89 4c 24 14 f6 c3 20 0f 44 f0 b8 00 00 00 00 0f 45 fa 0f 45 d0 8b 44 24 08 89 7c 24 40 89 74 24 18 89 54 24 34 83 c2 ff 83 d7 ff 81 fe 10 27 00 00 89 54 24 38 89 7c 24 44 0f b7 80 1a f9 45 00 73 ?? }
        // 60 instructions, picblockhash 0x3126740383d597b6
        $b4 = { 89 74 24 0c 89 d6 89 c2 8b 43 08 89 4c 24 10 89 5c 24 1c 89 54 24 08 89 74 24 24 3b 41 08 8b 43 0c 1b 41 0c 8b 46 08 0f 42 cb 89 d3 f2 0f 10 01 f2 0f 10 49 08 f2 0f 10 51 10 f2 0f 10 59 18 0f 93 c1 0f 92 c5 3b 42 08 8b 46 0c 1b 42 0c ba 00 00 00 00 f2 0f 11 4f 08 f2 0f 11 57 10 f2 0f 11 5f 18 f2 0f 11 07 0f 92 c0 83 d2 ff 84 c0 0f 45 f3 04 ff b8 00 00 00 00 0f b6 dd 0f b6 c9 f2 0f 10 66 18 f2 0f 10 76 10 f2 0f 10 2e f2 0f 10 7e 08 8b 74 24 04 19 c0 c1 e3 05 c1 e1 05 c1 e2 05 83 c7 20 c1 e0 05 03 5c 24 1c 03 4c 24 10 03 54 24 24 03 44 24 08 f2 0f 11 66 18 f2 0f 11 76 10 f2 0f 11 7e 08 f2 0f 11 2e 83 c6 e0 89 74 24 04 8b 74 24 0c 4e 0f 85 ?? ?? ?? ?? }
        // 59 instructions, picblockhash 0x2a16dcaff96eb161
        $b5 = { 89 5c 24 14 8b 5c 24 0c 89 44 24 10 89 4c 24 20 8b 4c 24 08 8b 43 08 8b 73 0c 3b 42 08 1b 72 0c 89 d6 0f 42 f3 0f 93 44 24 1c 0f 92 c4 f2 0f 10 06 f2 0f 10 4e 08 f2 0f 10 56 10 8b 77 08 3b 71 08 8b 77 0c 1b 71 0c 0f b6 f4 8d 34 76 8d 1c f3 be 00 00 00 00 89 5c 24 0c 89 fb 0f b6 7c 24 1c 0f 92 c0 83 d6 ff 84 c0 8d 3c 7f 8d 14 fa 89 df 0f 45 f9 04 ff 8d 04 76 f2 0f 10 67 10 f2 0f 10 1f f2 0f 10 6f 08 89 df 8b 5c 24 14 8d 3c c7 b8 00 00 00 00 19 c0 8d 04 40 8d 0c c1 8b 44 24 10 89 4c 24 08 8b 4c 24 20 f2 0f 11 48 08 f2 0f 11 50 10 f2 0f 11 00 83 c0 18 f2 0f 11 61 10 f2 0f 11 69 08 f2 0f 11 19 83 c1 e8 4b 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_95_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.95.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.95.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
        provisional = "true"
        provisional_reason = "mined from partial profile cells"
    strings:
        // 27 instructions, picblockhash 0xb8aded06b7069a27
        $b0 = { 55 89 e5 53 57 56 83 e4 f8 83 ec 30 89 0c 24 8b 4d 0c 8b 5d 08 8b 32 8b 7a 04 e8 ?? ?? ?? ?? 58 89 54 24 04 89 44 24 0c 0f b7 49 0a c1 eb 10 89 5c 24 14 66 89 4c 24 2a 89 c9 89 f3 0f b7 f1 89 f8 8d 7e ff 83 ff 2b 0f 87 ?? ?? ?? ?? }
        // 27 instructions, picblockhash 0x6d4659298056972b
        $b1 = { 89 54 24 14 89 04 24 f2 0f 11 84 24 80 00 00 00 b9 00 00 10 00 8b bc 24 84 00 00 00 8b 84 24 80 00 00 00 49 89 fe 89 fa 21 f9 89 7c 24 04 c1 ee 14 0f a4 c2 01 8d 99 00 00 10 00 81 e6 ff 07 00 00 81 e2 ff ff 1f 00 85 f6 89 74 24 10 0f 44 da 8d 14 00 0f 45 d0 89 5c 24 08 09 c1 bb ff ff ef 7f 89 54 24 0c ba ff ff ff ff 74 ?? }
        // 26 instructions, picblockhash 0xb9c52ed34924c5a5
        $b2 = { 8b 44 24 04 89 54 24 08 bb 6e 68 46 00 b9 01 00 00 00 89 74 24 0c 0f bf f7 89 c2 c1 ea 1f 85 c0 b8 b4 ae 45 00 0f 48 c3 0f 49 d9 80 7c 24 14 00 0f 45 d1 0f 45 d8 66 85 ff b8 f4 ff ff ff b9 05 00 00 00 0f 48 c8 0f af f1 0f b7 0c 24 81 fe c0 3e 00 00 0f 92 c0 81 f9 01 04 00 00 b1 01 0f 83 ?? ?? ?? ?? }
        // 21 instructions, picblockhash 0xf89e2a527ed6d69e
        $b3 = { 8b 75 10 89 55 b8 8d 45 0c 8d 55 b8 8d 4d b0 89 45 cc c7 45 d0 f0 f2 40 00 89 55 d4 c7 45 d8 b0 f7 40 00 89 4d dc 8d 55 c4 8d 4d bc c7 45 e0 30 f8 40 00 89 55 e4 c7 45 e8 e0 c4 40 00 89 4d ec c7 45 f0 e0 c4 40 00 8d 55 cc b9 fe b2 45 00 56 e8 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x5f14137ddf991691
        $b4 = { 89 55 b8 8d 45 08 8d 55 b8 8d 4d b0 89 45 cc c7 45 d0 f0 f2 40 00 89 55 d4 c7 45 d8 b0 f7 40 00 89 4d dc 8d 55 c4 8d 4d bc c7 45 e0 30 f8 40 00 89 55 e4 c7 45 e8 e0 c4 40 00 89 4d ec c7 45 f0 e0 c4 40 00 8d 55 cc b9 ad b2 45 00 ff 75 10 e8 ?? ?? ?? ?? }
        // 19 instructions, picblockhash 0xa6d8966d0cd234a0
        $b5 = { 31 c0 66 85 f6 ba 7d b6 45 00 bf 7c b6 45 00 0f bf f6 66 c7 01 02 00 0f 4e fa 0f 9e c0 ba 01 00 00 00 40 29 f2 8d 76 ff 89 79 04 0f 4c d6 89 41 08 66 c7 41 0c 01 00 8b 34 24 66 89 51 0e 8b 54 24 04 }
    condition:
        3 of them
}

rule rustc_std_1_96_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.96.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.96.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
        provisional = "true"
        provisional_reason = "mined from partial profile cells"
    strings:
        // 16 instructions, picblockhash 0x9adefc7063042c15
        $b0 = { e8 ?? ?? ?? ?? 8d 4d c0 8d 7d e0 8d 55 a8 8d 75 c4 89 3a c7 42 04 79 37 42 00 89 72 08 c7 42 0c f8 37 42 00 89 4a 10 89 01 c7 42 14 b0 f4 40 00 b9 a0 10 46 00 68 18 11 46 00 e8 ?? ?? ?? ?? eb ?? }
        // 12 instructions, picblockhash 0xbff19fc0e1e3dc66
        $b1 = { c7 45 e4 00 00 00 80 8d 45 e4 89 f1 50 e8 ?? ?? ?? ?? 83 c4 04 89 c6 a1 ?? ?? ?? ?? 0f b6 00 a1 ?? ?? ?? ?? f0 ff 06 0f 8e ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0x976c27994f2a7d45
        $b2 = { 55 89 e5 b9 52 00 00 00 31 d2 e8 ?? ?? ?? ?? b9 2c 16 46 00 ba 1d 00 00 00 68 88 16 46 00 e8 ?? ?? ?? ?? 83 c4 04 }
        // 9 instructions, picblockhash 0x88fa51c1ce2ffbc2
        $b3 = { 8d 45 cf ba 2b 00 00 00 88 08 b9 19 21 46 00 68 0c 14 46 00 68 e4 11 46 00 50 e8 ?? ?? ?? ?? eb ?? }
        // 9 instructions, picblockhash 0x77245771a2c918f1
        $b4 = { 55 89 e5 8b 45 08 c7 40 0c 8f d0 80 99 c7 40 08 43 01 28 5e c7 40 04 dd e1 17 c4 c7 00 10 3c 5e da 5d c3 }
        // 9 instructions, picblockhash 0x30c273b5dd1642bd
        $b5 = { 55 89 e5 8b 45 08 c7 40 0c 5a b9 2d 37 c7 40 08 d7 0b 53 4c c7 40 04 6d 06 c4 40 c7 00 15 53 ab 66 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_97_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.97.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.97.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
        provisional = "true"
        provisional_reason = "mined from partial profile cells"
    strings:
        // 65 instructions, picblockhash 0x0698cdec8315d95b
        $b0 = { 8b 0c 24 8b 54 24 04 89 4c 24 0c 89 54 24 08 57 53 52 51 89 7c 24 20 e8 ?? ?? ?? ?? 83 c4 10 89 d6 89 c1 f7 e3 69 fe 00 ca 9a 3b 0f af f3 01 d6 89 ca 89 7c 24 1c 8b 7c 24 08 0f af 54 24 10 01 d6 29 44 24 0c ba 00 ca 9a 3b 89 c8 19 f7 f7 e2 89 de 89 44 24 08 8b 44 24 0c 89 d3 ba 00 ca 9a 3b 69 cf 00 ca 9a 3b 03 5c 24 1c f7 e2 01 ca ff 74 24 10 56 52 50 e8 ?? ?? ?? ?? 83 c4 10 89 c7 03 7c 24 08 11 da 83 c7 ff 81 d2 ff ff ff 3f 6a 00 68 00 ca 9a 3b 52 57 e8 ?? ?? ?? ?? 83 c4 10 8b 74 24 20 69 c8 00 ca 9a 3b 29 cf 89 56 04 89 06 89 7e 08 8d 65 f4 5e 5f 5b 5d c3 }
        // 30 instructions, picblockhash 0x78f07e1c5a5bb4ae
        $b1 = { 85 c0 ba c4 37 46 00 0f 45 d0 b8 09 00 00 00 0f 45 c1 89 54 24 1c 89 44 24 20 e8 ?? ?? ?? ?? 89 44 24 10 8d 44 24 1c c7 44 24 04 00 00 00 00 89 54 24 14 c6 44 24 08 00 89 44 24 2c 8d 44 24 10 c7 44 24 30 40 c7 40 00 89 44 24 34 c7 44 24 38 80 55 41 00 8d 44 24 2c 8d 4c 24 04 8d 54 24 24 50 68 cd 37 46 00 51 52 e8 ?? ?? ?? ?? 83 c4 10 0f b6 44 24 24 3c ff 74 ?? }
        // 27 instructions, picblockhash 0xe3ba073a7d2bfb81
        $b2 = { 8b 55 ec 80 c9 07 8a 3f 89 4d c4 89 f9 89 4d c8 8b 32 88 7d f2 8a 7d f3 89 75 c0 8b 72 10 80 ff 03 8d 7c 06 02 8d 44 06 08 89 45 bc 8d 46 04 89 7d b8 8b 79 08 89 45 b4 0f b6 42 1e 88 45 eb 8b 42 04 8b 51 04 89 55 dc 89 ca 0f b6 cf 0f 83 ?? ?? ?? ?? }
        // 26 instructions, picblockhash 0x4b40e38c04ad201c
        $b3 = { 55 89 e5 53 57 56 83 e4 f8 81 ec 98 00 00 00 8b 45 08 89 cb 0f 57 c0 c7 44 24 38 00 00 00 00 c7 44 24 40 00 00 00 00 c7 44 24 44 00 00 00 00 c7 44 24 48 07 00 00 00 f2 0f 11 44 24 4c f2 0f 11 44 24 51 c6 44 24 50 01 8d 4c 24 20 50 e8 ?? ?? ?? ?? 83 c4 04 8b 54 24 20 8b 44 24 24 8b 4c 24 28 83 fa ff 0f 84 ?? ?? ?? ?? }
        // 26 instructions, picblockhash 0x84f88bd5388f203b
        $b4 = { 8d 7d d8 8d 4d f0 8d 45 e8 31 db 83 27 00 89 08 88 5f 04 89 11 c7 40 04 30 f7 40 00 8d 75 e0 50 68 ec 46 46 00 57 56 e8 ?? ?? ?? ?? 83 c4 10 89 f1 e8 ?? ?? ?? ?? 83 27 00 88 5f 04 e8 ?? ?? ?? ?? 89 c3 80 e3 01 e8 ?? ?? ?? ?? 84 c0 74 ?? }
        // 24 instructions, picblockhash 0x22db88828a17ba68
        $b5 = { 57 8b 45 e8 ff 50 18 83 c4 04 31 c9 8d 75 b4 41 85 c0 0f 45 c8 0f 44 d0 8d 45 c0 83 20 00 89 0e 89 56 04 8d 4d 08 8d 55 d8 c6 40 04 00 89 0a c7 42 04 b0 60 42 00 89 72 08 c7 42 0c 40 c7 40 00 8d 75 d0 52 68 ea 47 46 00 }
    condition:
        3 of them
}

rule rustc_std_1_98_1_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.98.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.98.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
        provisional = "true"
        provisional_reason = "mined from partial profile cells"
    strings:
        // 66 instructions, picblockhash 0x3b096385577fe6ca
        $b0 = { 8b 44 24 08 8b 4c 24 0c 89 04 24 89 4c 24 1c ff 74 24 04 53 51 50 e8 ?? ?? ?? ?? 83 c4 10 89 d9 89 5c 24 24 89 d3 89 c6 69 fb 00 ca 9a 3b f7 e1 0f af d9 8b 0c 24 01 d3 89 f2 89 7c 24 20 8b 7c 24 1c 0f af 54 24 04 01 d3 29 c1 ba 00 ca 9a 3b 89 f0 19 df f7 e2 89 d3 89 04 24 89 c8 b9 00 ca 9a 3b 69 f7 00 ca 9a 3b 03 5c 24 20 f7 e1 01 f2 ff 74 24 04 ff 74 24 28 52 50 e8 ?? ?? ?? ?? 83 c4 10 89 c6 03 34 24 11 da 83 c6 ff 81 d2 ff ff ff 3f 6a 00 68 00 ca 9a 3b 52 56 e8 ?? ?? ?? ?? 83 c4 10 8b 7c 24 28 69 c8 00 ca 9a 3b 29 ce 89 57 04 89 07 89 77 08 8d 65 f4 5e 5f 5b 5d c3 }
        // 47 instructions, picblockhash 0x9a6381c9be3fe4d9
        $b1 = { 55 89 e5 53 57 56 89 c8 31 d2 be 1b 00 00 00 c1 e0 0b 81 f9 fc b2 01 00 0f 42 f2 8b 3c b5 90 ce 45 00 c1 e7 0b 39 c7 8d 7e 0d 0f 47 fe 8b 34 bd 78 ce 45 00 c1 e6 0b 39 c6 8d 77 07 0f 47 f7 8b 3c b5 68 ce 45 00 c1 e7 0b 39 c7 8d 7e 03 0f 47 fe 8b 34 bd 64 ce 45 00 c1 e6 0b 39 c6 8d 77 02 0f 47 f7 8b 3c b5 60 ce 45 00 c1 e7 0b 39 c7 8d 7e 01 0f 47 fe 31 db 8b 34 bd 5c ce 45 00 c1 e6 0b 39 c6 be b5 05 00 00 0f 94 c3 11 fb 8b 04 9d 5c ce 45 00 c1 e8 15 83 fb 34 77 ?? }
        // 42 instructions, picblockhash 0xdb239747736685d1
        $b2 = { 8b 44 24 10 8b 54 24 28 8b 7c 24 48 89 84 24 80 00 00 00 89 94 24 84 00 00 00 8b 54 24 54 89 bc 24 88 00 00 00 8b 7c 24 50 89 94 24 8c 00 00 00 8b 54 24 2c 89 bc 24 90 00 00 00 8b 7c 24 58 89 94 24 94 00 00 00 8b 54 24 4c 89 bc 24 98 00 00 00 8b 7c 24 64 89 94 24 9c 00 00 00 8b 54 24 68 89 bc 24 a0 00 00 00 89 94 24 a4 00 00 00 89 8c 24 a8 00 00 00 89 8c 24 ac 00 00 00 8b 4c 24 24 8b 54 24 60 89 8c 24 b0 00 00 00 89 94 24 b4 00 00 00 8d 8c 24 80 00 00 00 f2 0f 10 41 30 f2 0f 10 49 28 f2 0f 10 51 20 f2 0f 10 59 18 f2 0f 10 61 10 f2 0f 10 29 f2 0f 10 71 08 f2 0f 11 46 30 f2 0f 11 4e 28 f2 0f 11 56 20 f2 0f 11 5e 18 f2 0f 11 66 10 f2 0f 11 76 08 f2 0f 11 2e c6 46 78 02 }
        // 39 instructions, picblockhash 0x6af804a095168af2
        $b3 = { 89 44 24 38 89 54 24 3c 8d 7c 24 5c 68 00 02 00 00 6a 00 57 e8 ?? ?? ?? ?? 83 c4 0c 8d 44 24 40 89 de 89 7c 24 48 c7 44 24 4c 00 02 00 00 c7 44 24 54 00 00 00 00 c7 44 24 50 00 00 00 00 89 44 24 18 8d 44 24 48 c7 44 24 1c 80 c4 40 00 89 44 24 08 8d 44 24 38 c7 44 24 04 00 00 00 00 c7 04 24 ff 00 00 00 89 44 24 20 8b 44 24 14 c7 44 24 24 b0 5c 41 00 89 5c 24 28 c7 44 24 2c e0 67 42 00 89 44 24 30 c7 44 24 34 80 c4 40 00 89 e3 8d 44 24 18 ba 24 27 46 00 89 d9 50 68 3a 2a 46 00 e8 ?? ?? ?? ?? 83 c4 08 0f b6 0c 24 84 c0 74 ?? }
        // 37 instructions, picblockhash 0x73313af40326cc1c
        $b4 = { 55 89 e5 53 57 56 89 c8 31 d2 c1 e0 0b 81 f9 bd 10 01 00 0f 93 c2 8d 34 92 8d 54 92 03 8b 3c b5 84 d0 45 00 c1 e7 0b 39 c7 0f 47 d6 8b 3c 95 7c d0 45 00 8d 72 01 c1 e7 0b 39 c7 0f 47 f2 8b 3c b5 7c d0 45 00 8d 56 01 c1 e7 0b 39 c7 0f 47 d6 31 db 8b 34 95 78 d0 45 00 c1 e6 0b 39 c6 0f 94 c3 11 d3 ba 2b 00 00 00 8b 04 9d 78 d0 45 00 c1 e8 15 83 fb 09 77 ?? }
        // 37 instructions, picblockhash 0x24ae83c0e91fd237
        $b5 = { 55 89 e5 53 57 56 89 c8 31 d2 be 06 00 00 00 c1 e0 0b 81 f9 00 fe 00 00 0f 42 f2 8b 3c b5 54 d0 45 00 c1 e7 0b 39 c7 8d 7e 03 0f 47 fe 8b 34 bd 4c d0 45 00 c1 e6 0b 39 c6 8d 77 01 0f 47 f7 8b 3c b5 4c d0 45 00 c1 e7 0b 39 c7 8d 7e 01 0f 47 fe 31 db 8b 34 bd 48 d0 45 00 c1 e6 0b 39 c6 be 23 00 00 00 0f 94 c3 11 fb 8b 04 9d 48 d0 45 00 c1 e8 15 83 fb 0a 77 ?? }
    condition:
        3 of them
}

rule rustc_std_1_99_0_i686_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.99.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-gnu"
        rustc_version = "1.99.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
        provisional = "true"
        provisional_reason = "newest version in the sweep: no newer release to test uniqueness against"
    strings:
        // 389 instructions, picblockhash 0x11575e6d3b84a044
        $b0 = { 8b 7c 24 18 8b 4f 08 8b 57 2c 8b 5f 28 89 0c 24 8b 4f 0c 89 d6 8b 04 24 89 4c 24 08 31 ce 89 d9 31 c3 39 c1 8b 47 38 1b 54 24 08 0f 92 c1 31 d2 3b 47 18 8b 47 68 0f b6 c9 0f 92 c2 09 f3 8b 77 6c 8b 5f 4c 0f 44 ca 89 f2 89 1c 24 31 da 8b 5f 48 89 54 24 08 89 c2 31 da 39 d8 1b 34 24 8b 77 78 0f 92 c3 31 c0 3b 77 58 0f b6 db 0f 92 c0 0b 54 24 08 0f 44 d8 0f b6 c1 f6 d1 c1 e0 05 89 c2 89 04 24 0f b6 c1 0f b6 cb f6 d3 83 e0 01 c1 e1 05 8b 74 17 0c c1 e0 05 89 4c 24 04 89 44 24 14 0f b6 c3 83 e0 01 c1 e0 05 89 74 24 28 89 44 24 08 8b 44 0f 4c 89 c3 31 f3 8b 74 0f 48 8b 4c 17 08 89 f2 31 ca 39 ce 8b 0c 24 1b 44 24 28 8b 44 24 04 8b 74 07 58 0f 92 44 24 28 31 c0 3b 74 0f 18 0f b6 4c 24 28 89 fe 0f 92 c0 09 da 0f 44 c8 8b 44 24 14 89 4c 24 28 8b 4c 24 08 8b 5c 07 0c 8b 54 0f 4c 89 d7 31 df 89 7c 24 20 8b 7c 0e 48 8b 4c 06 08 89 f0 89 fe 31 ce 39 cf 8b 7c 24 14 19 da 89 c3 8b 44 24 08 0f 92 c1 0f b6 c9 8b 54 03 58 31 c0 3b 54 3b 18 0f 92 c0 0b 74 24 20 8d 34 3b 89 f2 0f 44 c8 8b 44 24 04 84 c9 8d 7c 03 40 8b 04 24 0f 45 d7 80 7c 24 28 00 8d 04 03 0f 45 d0 0f 45 c7 0f 45 fe 84 c9 89 44 24 28 8b 44 24 08 8d 44 03 40 8b 5a 08 0f 45 f8 0f 44 f0 8b 42 0c 8b 4f 0c 89 74 24 14 89 7c 24 08 89 04 24 89 ce 31 c6 8b 47 08 89 c7 31 df 39 d8 1b 0c 24 8b 4c 24 08 8b 59 18 0f 92 c0 31 c9 0f b6 c0 3b 5a 18 0f 92 c1 09 f7 8b 7c 24 18 0f 44 c1 89 d1 84 c0 8b 44 24 08 0f 45 c8 0f 45 c2 8b 54 24 40 89 44 24 08 89 4c 24 20 c1 e2 05 8b 44 17 2c 8b 4c 17 0c 8b 5c 17 08 89 54 24 10 89 c6 89 0c 24 31 ce 8b 4c 17 28 89 cf 31 df 39 d9 8b 5c 24 18 1b 04 24 8b 4c 13 38 0f 92 04 24 31 c0 3b 4c 13 18 0f b6 0c 24 0f 92 c0 09 f7 8b 7c 13 4c 0f 45 c1 8b 4c 13 6c 89 7c 24 04 89 ce 31 fe 8b 7c 13 68 89 34 24 8b 74 13 48 89 fb 31 f3 39 f7 8b 7c 24 18 1b 4c 24 04 8b 74 17 78 0f 92 44 24 04 31 c9 3b 74 17 58 0f b6 74 24 04 0f 92 c1 0b 1c 24 0f 45 ce 0f b6 f0 f6 d0 0f b6 c0 0f b6 f9 f6 d1 c1 e6 05 83 e0 01 c1 e7 05 89 74 24 04 c1 e0 05 89 44 24 1c 0f b6 c1 89 f9 83 e0 01 89 4c 24 44 c1 e0 05 89 04 24 8b 44 24 18 01 d0 8b 5c 07 4c 8b 7c 06 0c 89 da 89 7c 24 3c 31 fa 8b 7c 01 48 89 54 24 34 89 ca 8b 4c 06 08 89 fe 31 ce 39 cf 8b 7c 02 58 1b 5c 24 3c 8b 5c 24 04 0f 92 c1 31 d2 3b 7c 03 18 0f b6 c9 0f 92 c2 0b 74 24 34 8b 34 24 0f 44 ca 8b 54 24 1c 89 4c 24 34 8b 4c 06 4c 8b 74 06 48 8b 5c 02 0c 89 cf 31 df 89 5c 24 38 8b 5c 02 08 89 7c 24 3c 89 f7 31 df 39 de 89 d6 1b 4c 24 38 8b 0c 24 8b 5c 01 58 0f 92 44 24 38 31 c9 3b 5c 02 18 0f b6 54 24 38 0f 92 c1 0b 7c 24 3c 8b 7c 24 04 0f 44 d1 8d 0c 30 8b 74 24 44 01 c7 84 d2 89 cb 8d 74 06 40 0f 45 de 80 7c 24 34 00 0f 45 df 0f 45 fe 0f 45 f1 84 d2 8b 14 24 89 7c 24 04 8b 7b 0c 8d 44 02 40 89 da 0f 45 f0 0f 44 c8 89 7c 24 44 8b 46 0c 89 0c 24 8b 5e 08 89 c1 31 f9 89 df 89 4c 24 1c 8b 4a 08 31 cf 39 cb 8b 5e 18 1b 44 24 44 0f 92 c0 31 c9 3b 5a 18 8b 5c 24 14 0f b6 c0 0f 92 c1 0b 7c 24 1c 8b 7c 24 28 f2 0f 10 47 18 f2 0f 10 4f 10 f2 0f 10 17 f2 0f 10 5f 08 8b 7c 24 20 0f 44 c1 8b 4c 24 04 84 c0 89 d0 0f 45 c6 0f 45 f2 f2 0f 10 67 08 f2 0f 10 77 18 f2 0f 10 6f 10 f2 0f 10 3f 8b 7c 24 08 f2 0f 11 44 24 70 f2 0f 11 4c 24 68 f2 0f 11 5c 24 60 f2 0f 11 54 24 58 f2 0f 11 a4 24 80 00 00 00 f2 0f 10 23 f2 0f 10 47 18 f2 0f 11 b4 24 90 00 00 00 f2 0f 11 ac 24 88 00 00 00 f2 0f 11 7c 24 78 f2 0f 10 4f 10 f2 0f 10 17 f2 0f 10 5f 08 f2 0f 10 7b 18 f2 0f 10 69 10 f2 0f 10 31 f2 0f 11 64 24 08 f2 0f 10 63 08 f2 0f 11 84 24 b0 00 00 00 f2 0f 11 8c 24 a8 00 00 00 f2 0f 11 9c 24 a0 00 00 00 f2 0f 11 94 24 98 00 00 00 f2 0f 11 bc 24 d0 00 00 00 f2 0f 10 51 08 f2 0f 10 48 18 f2 0f 10 78 10 f2 0f 10 58 08 f2 0f 10 44 24 08 f2 0f 11 64 24 28 f2 0f 10 63 10 f2 0f 11 84 24 b8 00 00 00 f2 0f 10 44 24 28 f2 0f 11 64 24 20 f2 0f 10 61 18 8b 4c 24 10 f2 0f 11 84 24 c0 00 00 00 f2 0f 10 44 24 20 f2 0f 11 84 24 c8 00 00 00 f2 0f 10 00 8b 04 24 f2 0f 11 64 0c 70 f2 0f 11 6c 0c 68 f2 0f 11 54 0c 60 f2 0f 11 74 0c 58 f2 0f 11 8c 0c 90 00 00 00 f2 0f 11 bc 0c 88 00 00 00 f2 0f 11 9c 0c 80 00 00 00 f2 0f 10 66 18 f2 0f 10 56 10 f2 0f 10 2e f2 0f 10 76 08 8b 74 24 40 f2 0f 11 44 0c 78 f2 0f 10 00 f2 0f 10 48 08 f2 0f 10 58 10 f2 0f 10 78 18 f2 0f 11 a4 0c b0 00 00 00 f2 0f 11 94 0c a8 00 00 00 f2 0f 11 b4 0c a0 00 00 00 f2 0f 11 ac 0c 98 00 00 00 b8 04 00 00 00 f2 0f 11 84 0c b8 00 00 00 f2 0f 11 8c 0c c0 00 00 00 f2 0f 11 9c 0c c8 00 00 00 f2 0f 11 bc 0c d0 00 00 00 eb ?? }
        // 240 instructions, picblockhash 0xf9df80ae49396ce5
        $b1 = { 89 9d 74 ff ff ff 8b 5d bc 8b 43 60 8b 33 8d 53 60 89 d9 8b 7b 08 89 55 84 39 f0 0f 47 f0 89 d0 0f 42 ca 8d 53 50 0f 42 c3 f2 0f 10 01 8d 4b 08 89 75 b4 8b 40 04 f2 0f 11 03 89 73 60 89 43 64 8b 43 50 39 f8 0f 47 f8 89 d0 0f 42 c1 0f 42 ca 89 7d c4 8b 11 8b 49 04 8b 40 04 89 4b 0c 89 53 08 89 7b 50 89 43 54 89 4d dc 89 55 ec 8d 53 48 8b 43 48 8b 4b 10 39 c8 0f 47 c8 89 d0 89 ce 89 4d b0 8d 4b 10 0f 42 c1 0f 42 ca 8b 11 8b 49 04 8b 40 04 89 4b 14 89 53 10 89 73 48 89 43 4c 89 4d e0 89 55 cc 31 d2 8b 4b 18 8b 43 38 39 c8 0f 47 c8 0f 92 c2 8d 43 38 89 ce 89 4d f0 8d 4b 18 0f 42 c1 c1 e2 05 8b 48 04 8b 7c 13 18 8b 44 13 1c 89 43 1c 89 7b 18 89 73 38 89 4b 3c 89 45 e4 8d 73 28 89 7d b8 8d 7b 30 8b 43 28 8b 4b 58 89 75 d4 89 7d c8 39 c1 0f 47 c1 89 c2 89 45 e8 8d 43 58 89 c1 0f 42 ce 0f 42 f0 8b 06 8b 49 04 8b 76 04 89 73 2c 89 43 28 89 53 58 89 4b 5c 31 c9 8b 43 30 8b 73 40 39 c6 0f 47 c6 8d 73 40 0f 92 c1 0f 42 f7 c1 e1 04 89 c2 89 45 d0 8b 46 04 8b 74 19 30 8b 4c 19 34 89 4b 34 89 73 30 89 53 40 89 43 44 8b 45 ec 39 c6 89 c2 0f 42 c6 0f 47 d6 8d 73 08 89 45 ec 8b 45 dc 89 b5 78 ff ff ff 8d 73 08 89 55 d8 0f 42 fe 8d 73 10 89 75 a4 8d 73 10 0f 42 c1 8b 4f 04 89 45 dc 89 43 0c 8b 45 ec 89 43 08 89 53 30 8b 55 cc 8b 45 b8 89 4b 34 8b 4d e0 39 d0 89 d7 0f 42 d0 0f 47 f8 8d 43 18 0f 42 4d e4 89 45 c0 8d 43 18 89 55 cc 89 7d e4 0f 42 c6 8d 73 58 8b 40 04 89 53 10 89 b5 68 ff ff ff 89 4b 14 89 7b 18 89 4d e0 8b 4d e8 89 43 1c 8b 43 20 39 c1 0f 46 c8 89 f0 89 ca 8d 4b 20 0f 42 c1 0f 42 ce 8b 75 f0 89 55 e8 8b 39 8b 49 04 8b 40 04 89 4d a0 89 4b 24 8b 4d b0 89 7b 20 89 53 58 89 43 5c 31 c0 8d 53 38 89 55 9c 8d 53 38 39 f1 0f 47 f1 8d 4b 48 0f 92 c0 89 4d b8 8d 4b 48 89 75 f0 0f 42 ca c1 e0 04 8b 54 18 38 8b 44 18 3c 8b 49 04 89 55 80 89 53 38 89 43 3c 89 85 7c ff ff ff 8b 45 c4 8b 55 d0 89 73 48 89 4b 4c 31 c9 8d 73 40 89 75 a8 8d 73 40 39 d0 0f 47 d0 8d 43 50 0f 92 c1 89 45 ac 8d 43 50 89 55 d0 0f 42 c6 c1 e1 04 8b 74 0b 40 8b 4c 0b 44 8b 40 04 89 4b 44 89 73 40 89 53 50 89 43 54 89 4d 94 89 75 88 89 fe 8b 55 a0 8b 0b 39 cf 89 c8 0f 47 c7 8d 7b 20 89 7d c4 8d 7b 20 0f 42 fb 8b 7f 04 72 ?? }
        // 208 instructions, picblockhash 0x7711e12f6e0f10d6
        $b2 = { 8b 55 bc 89 9d 74 ff ff ff 8b 42 18 8b 3a 8d 72 18 89 d1 8b 5a 08 39 f8 0f 42 ce 0f 42 f2 0f 47 f8 8b 46 04 8b 31 8b 49 04 89 7d d8 89 4a 04 89 32 89 7a 18 89 42 1c 8d 7a 38 8d 4a 08 89 75 f0 8b 42 38 89 4d cc 39 d8 0f 47 d8 89 f8 0f 42 c1 0f 42 cf 89 5d e4 8b 39 8b 49 04 8b 40 04 89 4a 0c 89 7a 08 89 5a 38 89 42 3c 89 4d d4 89 7d c8 8d 7a 28 8b 42 28 8b 4a 10 89 7d ec 39 c8 0f 47 c8 89 f8 89 cb 89 4d e0 8d 4a 10 0f 42 c1 89 4d d0 0f 42 cf 8d 7a 20 8b 31 8b 49 04 8b 40 04 89 7d dc 89 4a 14 89 72 10 89 5a 28 89 42 2c 89 4d c4 31 c9 89 75 c0 8b 5a 20 8b 42 40 39 d8 0f 47 d8 8d 42 40 0f 92 c1 0f 42 c7 c1 e1 05 8b 78 04 8b 44 11 24 8b 74 11 20 8b 4d e4 89 45 a4 89 42 24 8b 45 f0 89 72 20 89 75 a8 89 5a 40 89 7a 44 8d 7a 38 89 d6 89 7d b0 39 c1 0f 42 f7 0f 42 fa 0f 46 c8 8b 06 8b 76 04 8b 7f 04 89 4d e4 89 45 9c 89 02 89 72 04 89 4a 38 89 7a 3c 8b 7d c0 8b 45 a8 89 75 b8 8b 75 c4 39 f8 89 f9 0f 47 c8 0f 42 f8 8d 42 20 0f 42 75 a4 89 4d f0 8d 4a 10 89 7d c0 0f 42 c1 8b 4d f0 8b 40 04 89 7a 10 89 72 14 89 75 c4 8d 72 18 89 75 e8 89 4a 20 89 42 24 8b 45 d8 39 c3 0f 46 d8 8d 42 40 0f 42 c6 89 5d a4 8b 78 04 8d 42 40 89 85 78 ff ff ff 8d 42 40 0f 42 f0 8b 06 8b 4e 04 8d 72 28 89 4a 1c 89 42 18 89 5a 40 89 7a 44 89 4d a8 8b 7d e0 31 db 89 45 b4 8b 4a 30 39 f9 0f 47 f9 0f 92 c3 8d 4a 30 89 4d d8 0f 42 ce 8b 44 da 28 8b 74 da 2c 89 7d e0 8b 5d c4 8b 49 04 89 42 28 89 72 2c 89 7a 30 89 75 ac 8b 75 c0 8b 7d 9c 89 45 a0 8b 45 b4 89 4a 34 39 fe 89 f9 0f 47 ce 0f 43 f7 89 d7 8b 55 d0 0f 43 5d b8 89 4d b8 89 75 c0 0f 42 d7 89 5d c4 8b 52 04 89 5f 04 89 37 89 4f 10 8b 75 d4 8b 5d f0 89 57 14 8b 55 c8 39 d0 89 d1 0f 47 c8 0f 42 d0 8b 45 e8 0f 42 75 a8 89 55 c8 89 4d 9c 0f 42 45 cc 89 75 d4 8b 40 04 89 77 0c 8b 75 a0 89 57 08 89 4f 18 89 47 1c 8b 45 ec 39 de 89 f2 0f 47 de 89 de 0f 42 45 dc 8b 40 04 72 ?? }
        // 166 instructions, picblockhash 0x4985d3afc4f562d1
        $b3 = { 8b 5c 24 0c 8b 43 18 8b 4b 1c 8b 7b 48 8b 73 4c 8d 53 48 3b 03 1b 4b 04 8d 4b 30 0f 93 c0 0f 92 c4 3b 7b 30 1b 73 34 0f b6 f4 0f b6 c0 8d 3c 40 89 c8 8d 34 76 89 34 24 89 de 0f 42 c2 0f 42 d1 8b 0a 89 54 24 08 3b 0c fb 8b 4a 04 8d 14 fb 1b 4c fb 04 8b 18 8b 3c 24 89 d1 0f 42 c8 0f 92 44 24 04 3b 1c fe 8b 58 04 1b 5c fe 04 0f b6 5c 24 04 8d 3c fe 8b 74 24 08 0f 42 cf 0f 42 f8 0f 42 c2 84 db 0f 44 d6 84 db f2 0f 10 47 10 f2 0f 10 4f 08 8b 5c 24 0c 0f 45 c6 89 14 24 8b 10 f2 0f 11 44 24 40 f2 0f 10 07 f2 0f 11 4c 24 38 3b 11 8b 50 04 f2 0f 11 44 24 30 1b 51 04 89 ca 0f 42 d0 0f 42 c1 f2 0f 10 42 10 f2 0f 10 38 f2 0f 10 50 08 f2 0f 10 60 10 8b 04 24 f2 0f 10 1a f2 0f 10 6a 08 f2 0f 11 44 24 58 f2 0f 10 00 f2 0f 10 70 08 f2 0f 10 48 10 8b 44 24 10 f2 0f 11 6c 24 50 f2 0f 11 5c 24 48 f2 0f 11 7c 24 60 f2 0f 11 54 24 68 f2 0f 11 64 24 70 8d 04 c5 00 00 00 00 f2 0f 11 b4 24 80 00 00 00 f2 0f 11 44 24 78 f2 0f 11 8c 24 88 00 00 00 8d 0c 40 8b 44 0b 18 8b 54 0b 1c 8d 7c 0b 30 8d 74 0b 48 3b 04 0b 8b 44 0b 48 1b 54 0b 04 89 da 0f 93 44 24 08 0f 92 04 24 3b 44 0b 30 8b 44 0b 4c 1b 44 0b 34 89 f8 0f 42 c6 0f 42 f7 0f b6 7c 24 08 89 74 24 04 8d 1c 7f 8d 3c 0a 8b 16 3b 14 df 8b 56 04 1b 54 df 04 0f b6 14 24 8d 34 52 8d 14 df 0f 92 44 24 08 89 14 24 89 fa 8b 38 8b 1c 24 0f 42 d8 3b 3c f2 8b 78 04 1b 7c f2 04 8d 3c f2 8b 14 24 8b 74 24 04 0f 42 df 0f 42 f8 0f 42 c2 80 7c 24 08 00 f2 0f 10 3f f2 0f 10 5f 08 f2 0f 10 6f 10 0f 44 d6 80 7c 24 08 00 89 14 24 f2 0f 11 7c 0c 30 f2 0f 11 5c 0c 38 f2 0f 11 6c 0c 40 0f 45 c6 89 de 8b 10 3b 13 8b 50 04 1b 53 04 8b 54 24 14 0f 42 f0 0f 42 c3 f2 0f 10 36 f2 0f 10 00 f2 0f 10 48 08 f2 0f 10 78 10 8b 04 24 f2 0f 10 56 08 f2 0f 10 66 10 8b 74 24 10 f2 0f 11 74 0c 48 f2 0f 10 18 f2 0f 10 68 08 f2 0f 10 70 10 f2 0f 11 54 0c 50 f2 0f 11 64 0c 58 f2 0f 11 44 0c 60 f2 0f 11 4c 0c 68 f2 0f 11 7c 0c 70 b8 04 00 00 00 f2 0f 11 5c 0c 78 f2 0f 11 ac 0c 80 00 00 00 f2 0f 11 b4 0c 88 00 00 00 eb ?? }
        // 166 instructions, picblockhash 0xca8e795d19e506d1
        $b4 = { 8b 5c 24 10 8b 43 20 8b 4b 24 8b 7b 50 8b 73 54 8d 53 48 3b 43 08 1b 4b 0c 8d 4b 30 0f 93 c0 0f 92 c4 3b 7b 38 1b 73 3c 0f b6 f4 0f b6 c0 8d 3c 40 89 c8 8d 34 76 89 74 24 04 89 de 0f 42 c2 0f 42 d1 8b 4a 08 89 54 24 08 3b 4c fb 08 8b 4a 0c 8d 14 fb 1b 4c fb 0c 8b 58 08 8b 7c 24 04 89 d1 0f 42 c8 0f 92 44 24 0c 3b 5c fe 08 8b 58 0c 1b 5c fe 0c 0f b6 5c 24 0c 8d 3c fe 8b 74 24 08 0f 42 cf 0f 42 f8 0f 42 c2 84 db 0f 44 d6 84 db f2 0f 10 47 10 f2 0f 10 4f 08 0f 45 c6 89 54 24 04 8b 50 08 f2 0f 11 44 24 40 f2 0f 10 07 f2 0f 11 4c 24 38 8b 7c 24 10 3b 51 08 8b 50 0c f2 0f 11 44 24 30 1b 51 0c 89 ca 0f 42 d0 0f 42 c1 f2 0f 10 42 10 f2 0f 10 38 f2 0f 10 50 08 f2 0f 10 60 10 8b 44 24 04 f2 0f 10 1a f2 0f 10 6a 08 f2 0f 11 44 24 58 f2 0f 10 00 f2 0f 10 70 08 f2 0f 10 48 10 8b 44 24 18 f2 0f 11 6c 24 50 f2 0f 11 5c 24 48 f2 0f 11 7c 24 60 f2 0f 11 54 24 68 f2 0f 11 64 24 70 8d 04 c5 00 00 00 00 f2 0f 11 b4 24 80 00 00 00 f2 0f 11 44 24 78 f2 0f 11 8c 24 88 00 00 00 8d 0c 40 8b 44 0f 20 8b 54 0f 24 8b 74 0f 50 3b 44 0f 08 8b 44 0f 54 1b 54 0f 0c 89 fa 0f 93 c3 0f 92 44 24 04 3b 74 0f 38 8d 74 0f 48 1b 44 0f 3c 8d 7c 0f 30 89 f8 0f 42 c6 0f 42 f7 0f b6 fb 8d 1c 7f 8d 3c 0a 8b 56 08 89 74 24 0c 3b 54 df 08 8b 56 0c 1b 54 df 0c 0f b6 54 24 04 8d 34 52 8d 14 df 0f 92 44 24 08 89 54 24 04 89 fa 8b 78 08 8b 5c 24 04 0f 42 d8 3b 7c f2 08 8b 78 0c 1b 7c f2 0c 8d 3c f2 8b 54 24 04 8b 74 24 0c 0f 42 df 0f 42 f8 0f 42 c2 80 7c 24 08 00 f2 0f 10 3f f2 0f 10 5f 08 f2 0f 10 6f 10 0f 44 d6 80 7c 24 08 00 89 54 24 04 f2 0f 11 7c 0c 30 f2 0f 11 5c 0c 38 f2 0f 11 6c 0c 40 0f 45 c6 89 de 8b 50 08 3b 53 08 8b 50 0c 1b 53 0c 8b 54 24 20 0f 42 f0 0f 42 c3 f2 0f 10 36 f2 0f 10 00 f2 0f 10 48 08 f2 0f 10 78 10 8b 44 24 04 f2 0f 10 56 08 f2 0f 10 66 10 8b 74 24 18 f2 0f 11 74 0c 48 f2 0f 10 18 f2 0f 10 68 08 f2 0f 10 70 10 f2 0f 11 54 0c 50 f2 0f 11 64 0c 58 f2 0f 11 44 0c 60 f2 0f 11 4c 0c 68 f2 0f 11 7c 0c 70 b8 04 00 00 00 f2 0f 11 5c 0c 78 f2 0f 11 ac 0c 80 00 00 00 f2 0f 11 b4 0c 88 00 00 00 eb ?? }
        // 143 instructions, picblockhash 0x2ab383f0ade339e1
        $b5 = { 8b 55 a8 89 47 28 89 45 a4 8b 45 c4 89 5d f0 89 57 2c 89 5f 38 89 4f 3c 8b 55 c0 8b 4d c8 39 d1 89 d6 0f 47 f1 0f 42 d1 8b 4d cc 0f 42 45 d4 89 75 b4 0f 42 cf 8b 49 04 89 47 04 89 17 89 77 08 8b 45 b8 8b 55 dc 89 4f 0c 8b 4d a0 39 c1 0f 47 c1 89 d1 89 c6 89 45 b8 8b 45 d0 0f 42 c8 8b 59 04 89 f9 89 c7 0f 42 fa 8b 17 89 55 c0 8b 47 04 8b 7d ac 89 51 10 8b 55 e0 89 41 14 89 45 c8 8b 45 a4 89 71 20 89 fe 89 59 24 8b 5d e4 39 f8 0f 47 f0 0f 42 f8 8b 45 ec 0f 42 55 a8 89 75 d4 0f 42 45 e8 89 55 e0 8b 40 04 89 51 1c 8b 55 9c 89 79 18 89 71 28 89 fe 89 41 2c 31 c0 39 d3 0f 47 d3 8b 9d 78 ff ff ff 0f 92 c0 0f 42 5d d8 c1 e0 04 8b 7c 08 30 8b 44 08 34 8b 5b 04 89 45 e4 89 41 34 8b 45 c0 89 79 30 89 51 40 8b 55 e8 89 59 44 39 c6 89 c3 0f 42 55 d0 0f 47 de 0f 43 f0 8b 45 e0 0f 43 45 c8 8b 52 04 89 71 10 89 5d c8 89 41 14 89 59 18 89 45 e0 89 51 1c 8b 45 b8 8b 55 d4 89 fb 8b 7d ec 39 c2 0f 46 d0 8b 45 dc 89 55 d4 89 fa 0f 42 d0 8b 52 04 89 55 b8 89 c2 0f 42 d7 8b 42 04 8b 3a 8b 55 b0 89 45 c0 89 41 24 8b 45 d4 89 79 20 89 7d c4 8b 7d f0 89 41 28 8b 45 b8 39 df 0f 42 55 d8 0f 46 fb 89 41 2c 8b 45 e4 0f 42 59 38 8b 52 04 0f 42 41 3c 89 59 30 89 5d f0 89 41 34 89 79 38 89 51 3c 8b 55 b4 89 45 e4 8b 45 d0 39 d6 0f 42 45 cc 0f 47 d6 8b 78 04 8b 45 e0 72 ?? }
    condition:
        3 of them
}
