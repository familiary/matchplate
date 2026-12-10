rule rustc_std_1_39_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.39.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.39.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 32 instructions, picblockhash 0x3862f00856262730
        $b0 = { 48 8b 84 24 90 01 00 00 48 89 84 24 38 02 00 00 48 8d 8c 24 40 02 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 38 02 00 00 ba 01 00 00 00 e8 ?? ?? ?? ?? 48 8b 84 24 90 01 00 00 48 89 84 24 e0 02 00 00 48 8d 8c 24 e8 02 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 e0 02 00 00 ba 02 00 00 00 e8 ?? ?? ?? ?? 48 8b 84 24 90 01 00 00 48 89 84 24 e0 00 00 00 48 8d 8c 24 e8 00 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 e0 00 00 00 ba 03 00 00 00 e8 ?? ?? ?? ?? 4c 8b 54 24 38 4c 8d 44 24 50 45 31 c9 49 83 fa 29 72 ?? }
        // 23 instructions, picblockhash 0x4f0a3824d44f8a16
        $b1 = { 41 8b 2f 41 8b 77 04 48 8d 6c ad 00 48 01 dd 41 89 2f 48 c1 ed 20 48 8d 1c b6 48 01 eb 41 89 5f 04 48 c1 eb 20 41 8b 6f 08 48 8d 6c ad 00 48 01 dd 41 89 6f 08 48 c1 ed 20 41 8b 5f 0c 48 8d 1c 9b 48 01 eb 41 89 5f 0c 48 c1 eb 20 49 83 c7 10 48 83 c2 fc 75 ?? }
        // 23 instructions, picblockhash 0xf1ffa47d47f9a772
        $b2 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 48 49 89 d7 8a 5a 39 31 c0 84 db 0f 95 c0 45 31 f6 80 fb 01 48 8d 44 00 ff 49 0f 44 c6 49 89 cc 48 83 c0 01 41 b8 00 00 00 00 48 83 f8 01 77 ?? }
        // 23 instructions, picblockhash 0xd7c86f9c78d9a5e9
        $b3 = { 8b 4f fc 48 c1 e0 20 48 09 c8 48 c1 e8 09 48 f7 e3 8b 47 f8 48 c1 ea 0b 69 ea 00 ca 9a 3b 29 e9 89 57 fc 48 c1 e1 20 48 09 c1 48 89 c8 48 c1 e8 09 48 f7 e3 48 c1 ea 0b 48 69 c2 00 ca 9a 3b 48 29 c1 89 57 f8 48 83 c7 f8 48 89 c8 48 83 c6 fe 75 ?? }
        // 23 instructions, picblockhash 0x13c7d58bc0511dfc
        $b4 = { 8b 11 8b 69 04 48 8d 14 92 48 8d 14 53 89 11 48 c1 ea 20 48 8d 6c ad 00 48 8d 14 6a 89 51 04 48 c1 ea 20 8b 69 08 48 8d 6c ad 00 48 8d 14 6a 89 51 08 48 c1 ea 20 8b 69 0c 48 8d 6c ad 00 48 8d 1c 6a 89 59 0c 48 c1 eb 20 48 83 c1 10 48 83 c0 fc 75 ?? }
        // 22 instructions, picblockhash 0xe28b795818137470
        $b5 = { e8 ?? ?? ?? ?? 4c 89 e0 48 c1 e0 30 48 89 c2 48 f7 da 66 45 85 e4 48 0f 49 d0 48 8d 84 24 90 01 00 00 48 8d 4c 24 38 48 0f 49 c8 48 c1 fa 30 e8 ?? ?? ?? ?? 48 8b b4 24 90 01 00 00 4c 8d bc 24 98 01 00 00 48 89 b4 24 e0 00 00 00 48 8d 8c 24 e8 00 00 00 41 b8 a0 00 00 00 4c 89 fa e8 ?? ?? ?? ?? 4d 89 f1 49 83 fe 0a 0f 82 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_41_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.41.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.41.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 13 instructions, picblockhash 0x5011535abeefb1d5
        $b0 = { 4c 8b 66 08 48 8b 10 48 8b 78 08 48 8b 68 10 48 8b 58 18 48 89 54 24 20 48 89 7c 24 28 48 89 6c 24 30 48 89 5c 24 38 44 8b 7e 54 44 8a 76 58 f6 46 50 08 75 ?? }
        // 12 instructions, picblockhash 0x56e591001534d55e
        $b1 = { 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 c7 44 24 28 00 00 00 00 31 c0 49 29 fc 4c 0f 42 e0 c7 46 54 30 00 00 00 c6 46 58 01 b0 01 31 ff 48 85 db 0f 84 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0x0c243f123e0e39c8
        $b2 = { 48 8b 04 10 48 8b 00 b9 01 00 00 00 48 89 4c 24 28 48 89 44 24 30 48 8b 44 be 10 48 8d 0d ?? ?? ?? ?? 48 63 14 81 48 01 ca 4c 89 e9 ff e2 }
        // 11 instructions, picblockhash 0x008984153cb74628
        $b3 = { 48 8b 00 48 8b 00 b9 01 00 00 00 48 89 4c 24 28 48 89 44 24 30 48 8b 44 be 10 48 8d 0d ?? ?? ?? ?? 48 63 14 81 48 01 ca 4c 89 e9 ff e2 }
        // 10 instructions, picblockhash 0xf083095b38c93e07
        $b4 = { 48 8b 44 be 28 b9 01 00 00 00 48 89 4c 24 28 48 89 44 24 30 48 8b 44 be 10 48 8d 0d ?? ?? ?? ?? 48 63 14 81 48 01 ca 4c 89 e9 ff e2 }
        // 8 instructions, picblockhash 0x57836437b5f4c1eb
        $b5 = { 4c 89 6c 24 28 48 89 44 24 30 48 8b 44 be 10 48 8d 0d ?? ?? ?? ?? 48 63 14 81 48 01 ca 31 c9 ff e2 }
    condition:
        3 of them
}

rule rustc_std_1_42_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.42.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.42.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 18 instructions, picblockhash 0x1f67789aa4315cb7
        $b0 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 68 4d 89 c6 49 89 d4 48 89 4c 24 28 49 8b 48 20 49 8b 40 28 ba 22 00 00 00 ff 50 20 84 c0 0f 85 ?? ?? ?? ?? }
        // 15 instructions, picblockhash 0x4fe66d3f9a45947e
        $b1 = { 41 8a 4f 10 31 d2 80 f9 03 0f 92 c2 80 f9 06 b9 02 00 00 00 0f 45 ca 31 d2 f6 c1 01 0f 94 c2 80 f9 02 48 8d 54 52 02 b9 05 00 00 00 48 0f 45 ca eb ?? }
        // 14 instructions, picblockhash 0xa16af92b9fd60c3e
        $b2 = { 49 8b 4e 20 49 8b 46 28 48 8b 40 20 ba 22 00 00 00 48 83 c4 68 5b 5d 5f 5e 41 5c 41 5d 41 5e 41 5f 48 ff e0 }
        // 11 instructions, picblockhash 0xd8dbe1b6418e22c6
        $b3 = { 49 89 f0 48 83 c4 28 5b 5d 5f 5e 41 5c 41 5d 41 5e 41 5f e9 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x74ffdb610b1c51fe
        $b4 = { 48 8b 54 24 28 48 01 da 49 29 dc 49 8b 4e 20 49 8b 46 28 4d 89 e0 ff 50 18 84 c0 74 ?? }
        // 9 instructions, picblockhash 0xb354019d7ab983e8
        $b5 = { 8b 46 f8 89 44 24 54 0f b6 06 88 44 24 58 8b 46 fc 89 44 24 50 48 8b 46 e8 48 85 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_43_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.43.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.43.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 109 instructions, picblockhash 0xa341810fbd35cab3
        $b0 = { 4c 8b 9c 24 98 01 00 00 31 d2 8b 84 24 90 01 00 00 4c 8b 94 24 b0 01 00 00 8b bc 24 a8 01 00 00 4d 85 db 4c 8b b4 24 f8 01 00 00 89 c1 89 84 24 a4 00 00 00 0f 44 c2 44 01 d9 0f 48 ca 4d 85 db 89 bc 24 a8 00 00 00 0f 44 ca 4d 85 d2 41 0f 95 c1 39 f8 0f 9f c2 44 21 ca 85 c0 41 0f 95 c0 44 21 c2 85 c0 41 0f 94 c0 45 21 c8 44 08 c2 41 89 f8 42 8d 14 17 48 8b bc 24 c8 01 00 00 44 0f 44 c0 39 ca 0f 4c d1 4d 85 d2 41 0f 45 c0 0f 45 ca 48 89 fb 48 89 bc 24 98 00 00 00 8b bc 24 c0 01 00 00 48 85 db 41 0f 95 c1 39 f8 89 bc 24 b8 00 00 00 0f 9f c2 44 21 ca 85 c0 41 0f 95 c0 44 21 c2 85 c0 41 0f 94 c0 45 21 c8 44 08 c2 41 89 f8 89 fa 48 8b bc 24 e0 01 00 00 44 0f 44 c0 01 da 39 ca 0f 4c d1 48 85 db 8b 9c 24 d8 01 00 00 41 0f 45 c0 0f 45 ca 48 85 ff 41 0f 95 c1 39 d8 89 9c 24 c8 00 00 00 0f 9f c2 44 21 ca 85 c0 41 0f 95 c0 44 21 c2 85 c0 41 0f 94 c0 45 21 c8 44 08 c2 41 89 d8 8d 14 3b 8b 9c 24 f0 01 00 00 44 0f 44 c0 39 ca 0f 4c d1 48 85 ff 41 0f 45 c0 0f 44 d1 4d 85 f6 89 9c 24 b0 00 00 00 41 0f 95 c1 39 c3 0f 9c c1 44 21 c9 85 c0 41 0f 95 c0 44 21 c1 85 c0 41 0f 94 c0 45 21 c8 44 08 c1 41 89 d8 42 8d 0c 33 44 0f 44 c0 39 d1 0f 4c ca 4d 85 f6 41 0f 45 c0 0f 45 d1 85 c0 89 84 24 88 00 00 00 74 ?? }
        // 63 instructions, picblockhash 0x91a531b8427a3a1a
        $b1 = { 8b 8c 24 88 00 00 00 45 31 c9 4c 89 7c 24 70 44 8b 84 24 a4 00 00 00 4c 89 64 24 68 4c 8b ac 24 70 01 00 00 c7 44 24 60 00 00 00 00 4c 8b 9c 24 c0 00 00 00 4c 89 74 24 58 4c 8b 94 24 d0 00 00 00 48 89 7c 24 48 41 29 c8 8b 94 24 b8 00 00 00 4d 63 c0 4d 01 e8 4d 85 db 44 8b 9c 24 a8 00 00 00 4d 0f 44 c1 4c 89 54 24 28 4c 89 84 24 a0 01 00 00 41 29 cb 4d 63 db 4d 01 eb 4d 85 d2 4d 0f 44 d9 29 ca 48 63 c2 8b 94 24 c8 00 00 00 4c 01 e8 4c 89 5c 24 20 48 83 bc 24 98 00 00 00 00 4c 89 9c 24 b8 01 00 00 49 0f 44 c1 29 ca 48 63 d2 48 89 84 24 88 00 00 00 4c 01 ea 48 85 ff 49 0f 44 d1 48 89 84 24 d0 01 00 00 8b 84 24 b0 00 00 00 48 89 94 24 e8 01 00 00 48 89 54 24 40 48 8b 94 24 98 00 00 00 29 c8 48 63 c8 48 8b 84 24 88 00 00 00 49 01 cd 4d 85 f6 4d 0f 44 e9 4c 8b 8c 24 90 00 00 00 48 89 54 24 38 31 d2 48 8d 8c 24 e8 00 00 00 4c 89 ac 24 00 02 00 00 48 89 4c 24 78 48 89 e9 4c 89 6c 24 50 41 bd ff ff ff ff 48 89 44 24 30 e8 ?? ?? ?? ?? 85 c0 0f 85 ?? ?? ?? ?? }
        // 48 instructions, picblockhash 0xb23b2b7edd8063c6
        $b2 = { 48 8b 84 24 60 01 00 00 48 c7 43 28 00 00 00 00 48 8d b4 24 f0 00 00 00 48 8b 94 24 68 01 00 00 48 c7 43 30 00 00 00 00 48 c7 43 38 00 00 00 00 c7 43 24 00 00 00 00 48 89 03 48 2b 84 24 88 00 00 00 48 89 53 08 48 8b 94 24 e8 00 00 00 48 c7 43 50 00 00 00 00 48 c7 43 58 00 00 00 00 48 89 43 10 8b 84 24 bc 00 00 00 48 89 53 48 48 c7 43 60 00 00 00 00 48 c7 43 68 00 00 00 00 89 43 18 8b 84 24 94 00 00 00 48 c7 84 24 e8 00 00 00 00 00 00 00 89 43 1c 8b 84 24 90 00 00 00 89 43 20 48 8b 84 24 e0 00 00 00 48 c7 84 24 e0 00 00 00 00 00 00 00 48 89 43 40 48 8b 84 24 60 03 00 00 48 89 74 24 58 48 89 5c 24 50 48 89 44 24 48 48 8b 84 24 58 03 00 00 48 89 44 24 40 8b 84 24 50 03 00 00 4c 8b 8c 24 40 03 00 00 4c 8b 84 24 a8 00 00 00 48 8b 94 24 f8 02 00 00 89 44 24 38 48 8b 84 24 38 03 00 00 48 8b 8c 24 f0 02 00 00 48 89 44 24 30 48 8b 84 24 30 03 00 00 48 89 44 24 28 48 8b 84 24 48 03 00 00 48 89 44 24 20 e8 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? }
        // 34 instructions, picblockhash 0xb627e40bdf499a89
        $b3 = { 48 8b 84 24 88 00 00 00 48 8d 9c 24 d0 01 00 00 ba c8 00 00 00 48 2b 84 24 18 01 00 00 4c 8d 0d ?? ?? ?? ?? 48 89 d9 4c 8d 05 ?? ?? ?? ?? 89 44 24 28 48 8b 84 24 10 01 00 00 48 89 44 24 20 e8 ?? ?? ?? ?? 45 31 c0 48 89 da 48 8b 8c 24 40 01 00 00 ff 94 24 38 01 00 00 48 8b 84 24 10 01 00 00 c7 84 24 48 01 00 00 01 00 00 00 48 8b 94 24 20 01 00 00 48 c7 84 24 68 01 00 00 00 00 00 00 48 89 84 24 50 01 00 00 48 8b 84 24 18 01 00 00 48 89 94 24 60 01 00 00 48 89 84 24 58 01 00 00 48 8b 84 24 30 01 00 00 48 89 84 24 70 01 00 00 48 8b 84 24 38 01 00 00 48 89 84 24 78 01 00 00 48 8b 84 24 40 01 00 00 48 89 84 24 80 01 00 00 48 8b 84 24 48 01 00 00 48 89 84 24 88 01 00 00 44 8b 84 24 88 01 00 00 45 85 c0 0f 84 ?? ?? ?? ?? }
        // 33 instructions, picblockhash 0xa91ea4800102bbf2
        $b4 = { 41 57 41 56 41 55 41 54 55 57 56 53 48 81 ec a8 02 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 10 01 00 00 8b 84 24 50 03 00 00 4d 85 c9 48 89 8c 24 f0 02 00 00 48 89 94 24 f8 02 00 00 4c 89 84 24 00 03 00 00 89 84 24 30 01 00 00 48 8b 84 24 58 03 00 00 4c 89 8c 24 08 03 00 00 48 c7 84 24 f0 00 00 00 00 00 00 00 48 c7 84 24 f8 00 00 00 00 00 00 00 48 89 84 24 38 01 00 00 48 8b 84 24 60 03 00 00 48 c7 84 24 00 01 00 00 00 00 00 00 48 c7 84 24 08 01 00 00 00 00 00 00 4c 89 84 24 18 01 00 00 4c 89 84 24 20 01 00 00 4c 89 8c 24 28 01 00 00 48 89 84 24 40 01 00 00 c7 84 24 48 01 00 00 00 00 00 00 48 c7 84 24 e0 00 00 00 00 00 00 00 48 c7 84 24 e8 00 00 00 00 00 00 00 0f 84 ?? ?? ?? ?? }
        // 33 instructions, picblockhash 0x5dd5c086047fce98
        $b5 = { 41 56 56 57 53 48 81 ec 98 00 00 00 48 89 d6 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 44 24 28 48 8d 05 ?? ?? ?? ?? 48 89 44 24 30 48 89 4c 24 38 48 89 44 24 40 48 89 54 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 c7 44 24 70 04 00 00 00 48 c7 44 24 78 00 00 00 00 48 8d 44 24 28 48 89 84 24 88 00 00 00 48 c7 84 24 90 00 00 00 03 00 00 00 49 8b 78 38 48 8d 4c 24 58 4c 8d 74 24 68 48 89 f2 4d 89 f0 ff d7 80 7c 24 58 03 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_44_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.44.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.44.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 30 instructions, picblockhash 0x36a0574d71ec44e9
        $b0 = { 48 8b 84 24 90 01 00 00 48 89 84 24 38 02 00 00 48 8d 8c 24 40 02 00 00 41 b8 a0 00 00 00 4c 89 d6 4c 89 d2 e8 ?? ?? ?? ?? 48 8d 8c 24 38 02 00 00 ba 01 00 00 00 e8 ?? ?? ?? ?? 48 8b 84 24 90 01 00 00 48 89 84 24 e0 02 00 00 48 8d 8c 24 e8 02 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 e0 02 00 00 ba 02 00 00 00 e8 ?? ?? ?? ?? 48 8b 84 24 90 01 00 00 48 89 84 24 e0 00 00 00 48 8d 8c 24 e8 00 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 e0 00 00 00 ba 03 00 00 00 e8 ?? ?? ?? ?? 45 31 c0 48 8b 74 24 38 }
        // 23 instructions, picblockhash 0x115a4d139058aa9f
        $b1 = { c6 44 24 2f 01 0f 10 40 20 0f 29 44 24 30 48 8d 54 24 2f 48 89 54 24 40 8b 50 34 44 8a 40 38 0f 10 00 0f 10 48 10 89 8c 24 80 00 00 00 89 94 24 84 00 00 00 44 88 84 24 88 00 00 00 0f 29 44 24 50 0f 29 4c 24 60 48 8d 4c 24 30 48 89 4c 24 70 48 8d 05 ?? ?? ?? ?? 48 89 44 24 78 48 89 fa 4d 89 f8 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0xf63b2959a930ee22
        $b2 = { 8b 38 8b 70 04 48 8d 3c bf 48 8d 6c 7d 00 89 28 48 c1 ed 20 48 8d 3c b6 48 8d 6c 7d 00 89 68 04 48 c1 ed 20 8b 78 08 48 8d 3c bf 48 8d 6c 7d 00 89 68 08 48 c1 ed 20 8b 78 0c 48 8d 3c bf 48 8d 6c 7d 00 89 68 0c 48 c1 ed 20 48 83 c0 10 48 83 c2 fc 75 ?? }
        // 21 instructions, picblockhash 0xffd44cb5527344f4
        $b3 = { 48 8b 8c 24 90 00 00 00 48 89 8c 24 d0 00 00 00 0f 28 44 24 60 0f 28 4c 24 70 0f 28 94 24 80 00 00 00 0f 29 84 24 e0 00 00 00 0f 29 8c 24 f0 00 00 00 0f 29 94 24 00 01 00 00 48 89 8c 24 10 01 00 00 48 89 3e 48 89 5e 08 48 89 46 10 0f 28 84 24 e0 00 00 00 0f 28 8c 24 f0 00 00 00 0f 28 94 24 00 01 00 00 0f 11 46 18 0f 11 4e 28 0f 11 56 38 48 8b 84 24 10 01 00 00 48 89 46 48 e9 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0xd26bfd84dd398dce
        $b4 = { 48 8b 8c 24 90 00 00 00 48 89 8c 24 d0 00 00 00 0f 28 44 24 60 0f 28 4c 24 70 0f 28 94 24 80 00 00 00 0f 29 94 24 c0 00 00 00 0f 29 8c 24 b0 00 00 00 0f 29 84 24 a0 00 00 00 48 89 3e 48 89 5e 08 48 89 46 10 0f 28 84 24 a0 00 00 00 0f 28 8c 24 b0 00 00 00 0f 28 94 24 c0 00 00 00 0f 11 46 18 0f 11 4e 28 0f 11 56 38 48 8b 84 24 d0 00 00 00 48 89 46 48 eb ?? }
        // 14 instructions, picblockhash 0xcde8ac941c5df469
        $b5 = { 4c 01 f6 48 89 f9 4c 89 f2 49 89 f0 48 83 c4 28 5b 5d 5f 5e 41 5c 41 5d 41 5e 41 5f e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_45_2_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.45.2 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.45.2"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 55 instructions, picblockhash 0x4dff05ccf3812a9e
        $b0 = { 41 0f b7 1c 0f 66 0f 6e eb 41 0f b7 5c 0f 02 66 0f 6e f3 66 41 0f db e8 66 41 0f db f0 66 0f 60 ea 66 0f 61 ea 66 0f 62 ea 66 0f 60 f2 66 0f 61 f2 66 0f 62 f2 66 0f 6f fc 66 0f f3 fd 66 0f 70 dd 4e 66 0f 6f ec 66 0f f3 eb f2 0f 10 ef 66 0f 56 e8 66 0f 6f c4 66 0f f3 c6 66 0f 70 de 4e 66 0f 6f f4 66 0f f3 f3 f2 0f 10 f0 66 0f 56 f1 41 0f b7 5c 0f 04 66 0f 6e c3 41 0f b7 5c 0f 06 66 0f 6e cb 66 41 0f db c0 66 41 0f db c8 66 0f 60 c2 66 0f 61 c2 66 0f 62 c2 66 0f 60 ca 66 0f 6f dc 66 0f f3 d8 66 0f 61 ca 66 0f 70 f8 4e 66 0f 6f c4 66 0f f3 c7 66 0f 62 ca f2 0f 10 c3 66 0f 6f dc 66 0f f3 d9 66 0f 56 c5 66 0f 70 e9 4e 66 0f 6f cc 66 0f f3 cd f2 0f 10 cb 66 0f 56 ce 48 83 c1 08 48 83 c2 fe 0f 85 ?? ?? ?? ?? }
        // 55 instructions, picblockhash 0x19d5222cfd4b84ac
        $b1 = { 41 0f b7 2c 17 66 0f 6e ed 41 0f b7 6c 17 02 66 0f 6e f5 66 41 0f db e8 66 41 0f db f0 66 0f 60 ea 66 0f 61 ea 66 0f 62 ea 66 0f 60 f2 66 0f 61 f2 66 0f 62 f2 66 0f 6f fc 66 0f f3 fd 66 0f 70 dd 4e 66 0f 6f ec 66 0f f3 eb f2 0f 10 ef 66 0f 56 e8 66 0f 6f c4 66 0f f3 c6 66 0f 70 de 4e 66 0f 6f f4 66 0f f3 f3 f2 0f 10 f0 66 0f 56 f1 41 0f b7 6c 17 04 66 0f 6e c5 41 0f b7 6c 17 06 66 0f 6e cd 66 41 0f db c0 66 41 0f db c8 66 0f 60 c2 66 0f 61 c2 66 0f 62 c2 66 0f 60 ca 66 0f 6f dc 66 0f f3 d8 66 0f 61 ca 66 0f 70 f8 4e 66 0f 6f c4 66 0f f3 c7 66 0f 62 ca f2 0f 10 c3 66 0f 6f dc 66 0f f3 d9 66 0f 56 c5 66 0f 70 e9 4e 66 0f 6f cc 66 0f f3 cd f2 0f 10 cb 66 0f 56 ce 48 83 c2 08 48 83 c0 fe 0f 85 ?? ?? ?? ?? }
        // 39 instructions, picblockhash 0x796cbaebebd2403c
        $b2 = { 41 0f b7 3c 14 66 0f 6e ef 41 0f b7 7c 14 02 66 0f 6e f7 66 0f db ea 66 0f db f2 66 0f 74 eb 66 0f 60 e8 66 0f 61 e8 66 0f 70 ed d4 66 0f db ec 66 0f d4 e8 66 0f 74 f3 66 0f 60 f0 66 0f 61 f0 66 0f 70 f6 d4 66 0f db f4 66 0f d4 f1 41 0f b7 7c 14 04 66 0f 6e c7 41 0f b7 7c 14 06 66 0f 6e cf 66 0f db c2 66 0f db ca 66 0f 74 c3 66 0f 60 c0 66 0f 61 c0 66 0f 70 c0 d4 66 0f db c4 66 0f d4 c5 66 0f 74 cb 66 0f 60 c8 66 0f 61 c8 66 0f 70 c9 d4 66 0f db cc 66 0f d4 ce 48 83 c2 08 48 83 c3 fe 0f 85 ?? ?? ?? ?? }
        // 39 instructions, picblockhash 0x1a8d174b1bb85a45
        $b3 = { 41 0f b7 1c 0c 66 0f 6e eb 41 0f b7 5c 0c 02 66 0f 6e f3 66 0f db ea 66 0f db f2 66 0f 74 eb 66 0f 60 e8 66 0f 61 e8 66 0f 70 ed d4 66 0f db ec 66 0f d4 e8 66 0f 74 f3 66 0f 60 f0 66 0f 61 f0 66 0f 70 f6 d4 66 0f db f4 66 0f d4 f1 41 0f b7 5c 0c 04 66 0f 6e c3 41 0f b7 5c 0c 06 66 0f 6e cb 66 0f db c2 66 0f db ca 66 0f 74 c3 66 0f 60 c0 66 0f 61 c0 66 0f 70 c0 d4 66 0f db c4 66 0f d4 c5 66 0f 74 cb 66 0f 60 c8 66 0f 61 c8 66 0f 70 c9 d4 66 0f db cc 66 0f d4 ce 48 83 c1 08 48 83 c2 fe 0f 85 ?? ?? ?? ?? }
        // 39 instructions, picblockhash 0xc9570fb8f9a289ea
        $b4 = { 0f b7 1c 2f 66 0f 6e eb 0f b7 5c 2f 02 66 0f 6e f3 66 0f db ea 66 0f db f2 66 0f 74 eb 66 0f 60 e8 66 0f 61 e8 66 0f 70 ed d4 66 0f db ec 66 0f d4 e8 66 0f 74 f3 66 0f 60 f0 66 0f 61 f0 66 0f 70 f6 d4 66 0f db f4 66 0f d4 f1 0f b7 5c 2f 04 66 0f 6e c3 0f b7 5c 2f 06 66 0f 6e cb 66 0f db c2 66 0f db ca 66 0f 74 c3 66 0f 60 c0 66 0f 61 c0 66 0f 70 c0 d4 66 0f db c4 66 0f d4 c5 66 0f 74 cb 66 0f 60 c8 66 0f 61 c8 66 0f 70 c9 d4 66 0f db cc 66 0f d4 ce 48 83 c5 08 48 83 c1 fe 0f 85 ?? ?? ?? ?? }
        // 33 instructions, picblockhash 0xd84499e6ea2cb95d
        $b5 = { 4d 89 cf 4c 89 c7 89 d3 48 8b b4 24 00 01 00 00 48 89 74 24 50 48 89 f1 e8 ?? ?? ?? ?? 49 89 c6 c7 44 24 2c 00 00 00 00 48 8d 54 24 2c 48 89 f1 e8 ?? ?? ?? ?? 49 89 c4 83 7c 24 2c 01 49 83 dc 00 48 89 f1 e8 ?? ?? ?? ?? 48 8d 4c 24 50 48 89 4c 24 58 48 89 4c 24 60 4c 89 64 24 68 48 89 44 24 40 48 89 44 24 70 48 8d 44 24 58 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 8d 44 24 60 48 89 84 24 88 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 4d 85 f6 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_47_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.47.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.47.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 36 instructions, picblockhash 0x82f1c3fbf63ccdf2
        $b0 = { 4c 89 de 48 c1 e6 04 48 c1 e1 04 41 0f 10 04 30 0f 29 44 24 20 41 0f 10 04 08 41 0f 11 04 30 0f 28 44 24 20 41 0f 11 04 08 89 c1 c1 e1 0d 31 c1 89 c8 c1 e8 11 31 c8 41 89 c1 41 c1 e1 05 41 31 c1 44 89 c8 c1 e0 0d 44 31 c8 89 c6 c1 ee 11 31 c6 89 f1 c1 e1 05 31 f1 49 c1 e1 20 4c 09 c9 4c 21 d1 31 c0 48 39 d1 48 0f 43 c2 49 83 cb 01 49 39 d3 73 ?? }
        // 35 instructions, picblockhash 0x33bfcde67f8bf082
        $b1 = { 4d 01 db 49 c1 e1 04 48 c1 e1 04 43 0f 10 04 08 0f 29 44 24 20 41 0f 10 04 08 43 0f 11 04 08 0f 28 44 24 20 41 0f 11 04 08 89 c1 c1 e1 0d 31 c1 89 c8 c1 e8 11 31 c8 89 c1 c1 e1 05 31 c1 89 c8 c1 e0 0d 31 c8 89 c6 c1 ee 11 31 c6 89 f0 c1 e0 05 31 f0 48 c1 e1 20 48 01 c1 4c 21 d1 31 f6 48 39 d1 48 0f 43 f2 49 39 d3 0f 83 ?? ?? ?? ?? }
        // 35 instructions, picblockhash 0xf878a6504e98e103
        $b2 = { 56 57 53 48 83 ec 40 48 89 d6 48 89 cf 48 8d 59 08 48 8b 4a 20 48 8b 42 28 48 8d 15 ?? ?? ?? ?? 41 b8 09 00 00 00 ff 50 18 48 89 74 24 28 88 44 24 30 c6 44 24 31 00 48 89 7c 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 74 24 28 4c 8d 4c 24 38 41 b8 0b 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 48 89 5c 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 4c 8d 4c 24 38 41 b8 09 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 80 7c 24 31 00 8a 44 24 30 74 ?? }
        // 33 instructions, picblockhash 0xa13d3884be14cd72
        $b3 = { 4d 89 ce 4c 89 c5 41 89 d4 48 8b bc 24 00 01 00 00 48 89 7c 24 50 48 89 f9 e8 ?? ?? ?? ?? 48 89 c6 c7 44 24 2c 00 00 00 00 48 8d 54 24 2c 48 89 f9 e8 ?? ?? ?? ?? 49 89 c7 83 7c 24 2c 01 49 83 df 00 48 89 f9 e8 ?? ?? ?? ?? 48 8d 4c 24 50 48 89 4c 24 58 48 89 4c 24 60 4c 89 7c 24 68 48 89 44 24 40 48 89 44 24 70 48 8d 44 24 58 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 8d 44 24 60 48 89 84 24 88 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 48 85 f6 74 ?? }
        // 25 instructions, picblockhash 0xbe49920611907b83
        $b4 = { 8b 42 10 41 89 c0 41 c1 e8 10 49 89 f1 48 8b 7a 30 48 8b 6a 20 48 8b 72 28 48 89 04 24 0f b6 d8 8d 0c dd 00 00 00 00 f6 d9 49 c7 c3 ff ff ff ff 49 d3 eb 48 89 6c 24 10 48 8d 04 2f 48 89 44 24 08 48 89 74 24 38 48 89 f0 48 89 7c 24 40 48 29 f8 4c 89 ce 48 89 44 24 18 48 89 5c 24 20 41 89 dc 41 80 c4 ff }
        // 24 instructions, picblockhash 0xec70267bc09c0c66
        $b5 = { 8b 3e 8b 46 04 48 8d 3c bf 48 01 ef 89 3e 48 c1 ef 20 48 8d 04 80 48 01 f8 89 46 04 48 c1 e8 20 8b 6e 08 48 8d 6c ad 00 48 01 c5 89 6e 08 48 c1 ed 20 8b 46 0c 48 8d 04 80 48 01 e8 89 46 0c 48 83 c6 10 48 89 c5 48 c1 ed 20 48 83 c2 04 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_48_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.48.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.48.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 33 instructions, picblockhash 0x7e8ba0ee0fe1ba2a
        $b0 = { 48 8d 44 24 78 48 89 84 24 80 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 88 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 c7 44 24 50 01 00 00 00 48 c7 44 24 58 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 c7 44 24 70 00 00 00 00 48 8d 84 24 80 00 00 00 48 89 84 24 90 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 98 00 00 00 48 8d 8c 24 88 00 00 00 48 89 8c 24 a0 00 00 00 48 89 84 24 a8 00 00 00 48 8d 44 24 48 48 89 84 24 b0 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 b8 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 c0 00 00 00 48 c7 84 24 c8 00 00 00 03 00 00 00 48 c7 84 24 d0 00 00 00 00 00 00 00 48 8d 84 24 90 00 00 00 48 89 84 24 e0 00 00 00 48 c7 84 24 e8 00 00 00 03 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 8c 24 c0 00 00 00 e8 ?? ?? ?? ?? e9 ?? ?? ?? ?? }
        // 16 instructions, picblockhash 0x1715ba01030f2611
        $b1 = { 89 f8 83 cf 01 44 0f bd f7 41 83 f6 1c 41 c1 ee 02 41 83 f6 07 48 bb 00 00 00 00 05 00 00 00 48 09 c3 b8 03 00 00 00 bd 01 00 00 00 ba 5c 00 00 00 89 c0 48 8d 0d ?? ?? ?? ?? 48 63 04 81 48 01 c8 ff e0 }
        // 15 instructions, picblockhash 0x76f9615b3bd2a8ff
        $b2 = { 41 57 41 56 56 57 55 53 48 83 ec 28 48 89 d6 48 89 cf 48 8b 4a 20 48 8b 42 28 ba 27 00 00 00 ff 50 20 84 c0 74 ?? }
        // 15 instructions, picblockhash 0x28f1c5d5f37562c5
        $b3 = { 0f 28 05 ?? ?? ?? ?? 0f 11 00 0f 11 70 10 48 89 58 20 48 c7 40 28 00 00 00 00 48 89 70 30 48 c7 40 38 00 00 00 00 48 89 78 40 48 c7 40 48 00 00 00 00 0f 28 b4 24 90 00 00 00 48 81 c4 a0 00 00 00 5b 5f 5e c3 }
        // 13 instructions, picblockhash 0xce67a1e8e8ea119e
        $b4 = { 48 89 f1 31 d2 4d 89 f8 e8 ?? ?? ?? ?? 48 89 f1 ba 01 00 00 00 45 31 c0 e8 ?? ?? ?? ?? 48 89 f1 48 8b 54 24 38 e8 ?? ?? ?? ?? b8 07 00 00 00 eb ?? }
        // 12 instructions, picblockhash 0xaa2f8a2b0044a7f2
        $b5 = { 48 89 c3 48 0f ac cb 08 48 89 ca 48 c1 ea 08 48 c1 e1 38 89 ff 48 c1 e7 18 81 e3 ff ff ff 00 48 09 cb 48 09 fb c6 46 19 00 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_49_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.49.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.49.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 11 instructions, picblockhash 0x697ff3705052ccc8
        $b0 = { 48 89 c3 48 0f ac cb 08 48 89 ca 48 c1 ea 08 48 c1 e1 38 89 ff 48 c1 e7 18 81 e3 ff ff ff 00 48 09 cb 48 09 fb eb ?? }
        // 11 instructions, picblockhash 0xbb18e2b07e01509a
        $b1 = { 56 48 83 ec 20 48 89 ce 48 8b 02 4c 8b 52 08 48 89 c2 41 ff 52 28 48 89 f0 48 83 c4 20 5e c3 }
        // 9 instructions, picblockhash 0x4d01e9a8b66f6650
        $b2 = { 48 89 5c 24 40 40 88 6c 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 0d ?? ?? ?? ?? 4c 8d 0d ?? ?? ?? ?? 4c 8d 44 24 40 ba 2b 00 00 00 e8 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0x1d1eecdf1db90122
        $b3 = { 48 89 c1 e8 ?? ?? ?? ?? 49 89 c7 48 89 44 24 38 31 c9 b8 02 00 00 00 f0 49 0f b1 4f 28 0f 84 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0xc3bd748400110214
        $b4 = { 48 89 f9 48 89 da 41 b8 ff ff ff ff 45 31 c9 ff d6 0f b6 43 08 84 c0 0f 85 ?? ?? ?? ?? }
        // 7 instructions, picblockhash 0xc8b62f12aaa0b8a2
        $b5 = { 48 8b 5c 24 28 0f b6 6c 24 30 48 89 5c 24 40 40 88 6c 24 48 48 8b 35 ?? ?? ?? ?? 48 85 f6 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_50_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.50.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.50.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 14 instructions, picblockhash 0x88c5fc546c32885b
        $b0 = { 48 89 ea 48 01 ea 48 39 c2 48 0f 47 c2 48 83 f8 04 ba 04 00 00 00 48 0f 46 c2 45 31 c0 ba 18 00 00 00 48 f7 e2 41 0f 91 c0 49 c1 e0 03 48 85 ed 0f 84 ?? ?? ?? ?? }
        // 13 instructions, picblockhash 0x428ab958b634ea92
        $b1 = { 45 31 f6 48 83 fb 09 41 0f 97 c6 48 83 fb 0a 48 8d 5b 01 49 0f 43 dd 4c 89 f9 e8 ?? ?? ?? ?? 4c 8b 25 ?? ?? ?? ?? 4c 89 35 ?? ?? ?? ?? 48 8b 05 ?? ?? ?? ?? 48 85 c0 74 ?? }
        // 12 instructions, picblockhash 0x8b4df5805707a69f
        $b2 = { 48 83 ec 28 48 8d 0d ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? ba 08 00 00 00 41 b9 17 00 00 00 e8 ?? ?? ?? ?? 48 85 c0 48 8d 05 ?? ?? ?? ?? 48 0f 45 c2 48 89 05 ?? ?? ?? ?? 48 83 c4 28 c3 }
        // 12 instructions, picblockhash 0xeff73fb9eef3ece3
        $b3 = { 48 83 ec 28 48 8d 0d ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? ba 05 00 00 00 41 b9 13 00 00 00 e8 ?? ?? ?? ?? 48 85 c0 48 8d 05 ?? ?? ?? ?? 48 0f 45 c2 48 89 05 ?? ?? ?? ?? 48 83 c4 28 c3 }
        // 12 instructions, picblockhash 0x61ec1015d9f7c6aa
        $b4 = { 56 57 53 48 83 ec 60 48 89 ce 48 8d 3d ?? ?? ?? ?? 48 89 f9 e8 ?? ?? ?? ?? 48 89 7c 24 28 48 8b 3e 48 85 ff 75 ?? }
        // 12 instructions, picblockhash 0x17595e02bd4edfef
        $b5 = { 48 83 ec 28 48 8d 0d ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? ba 08 00 00 00 41 b9 14 00 00 00 e8 ?? ?? ?? ?? 48 85 c0 48 8d 05 ?? ?? ?? ?? 48 0f 45 c2 48 89 05 ?? ?? ?? ?? 48 83 c4 28 c3 }
    condition:
        3 of them
}

rule rustc_std_1_51_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.51.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.51.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 21 instructions, picblockhash 0x5428040edabfaeb6
        $b0 = { 41 0f b7 6c 14 02 66 0f 6e d5 66 0f 6f 1d ?? ?? ?? ?? 66 0f db d3 66 0f 6f 25 ?? ?? ?? ?? 66 0f 64 d4 66 0f 60 d2 66 0f 61 d2 66 0f 70 d2 d4 66 0f 6f 2d ?? ?? ?? ?? 66 0f db d5 66 0f d4 ca 41 0f b7 14 14 66 0f 6e d2 66 0f db d3 66 0f 64 d4 66 0f 60 d2 66 0f 61 d2 66 0f 70 d2 d4 66 0f db d5 66 0f d4 c2 }
        // 21 instructions, picblockhash 0xcefa6cf1eb040ce3
        $b1 = { 41 0f b7 54 0c 02 66 0f 6e d2 66 0f 6f 1d ?? ?? ?? ?? 66 0f db d3 66 0f 6f 25 ?? ?? ?? ?? 66 0f 64 d4 66 0f 60 d2 66 0f 61 d2 66 0f 70 d2 d4 66 0f 6f 2d ?? ?? ?? ?? 66 0f db d5 66 0f d4 ca 41 0f b7 0c 0c 66 0f 6e d1 66 0f db d3 66 0f 64 d4 66 0f 60 d2 66 0f 61 d2 66 0f 70 d2 d4 66 0f db d5 66 0f d4 c2 }
        // 16 instructions, picblockhash 0x0044d9701b284093
        $b2 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 48 4d 89 ce 4d 89 c7 48 89 cb 48 8b 39 4c 8d 6c 24 22 84 d2 0f 84 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0x314808dc6f313187
        $b3 = { 48 89 ea 48 01 ea 48 39 c2 48 0f 47 c2 48 83 f8 04 ba 04 00 00 00 48 0f 46 c2 45 31 c0 ba 18 00 00 00 48 f7 e2 41 0f 91 c0 49 c1 e0 03 48 85 ed 0f 85 ?? ?? ?? ?? }
        // 13 instructions, picblockhash 0xacf32b510a799997
        $b4 = { 48 8b b4 24 00 01 00 00 48 89 f1 31 d2 4c 8b 44 24 48 e8 ?? ?? ?? ?? 48 89 f1 ba 01 00 00 00 45 31 c0 e8 ?? ?? ?? ?? 48 89 f1 48 8b 54 24 38 e8 ?? ?? ?? ?? bf 07 00 00 00 }
        // 12 instructions, picblockhash 0xac0b885815726778
        $b5 = { 48 89 5c 24 38 48 c7 44 24 40 01 00 00 00 48 83 fe 01 0f 94 44 24 28 48 c7 44 24 20 03 00 00 00 48 8d 54 24 20 4c 89 f9 41 ff 56 18 48 8b 44 24 20 48 89 44 24 40 48 8d 4c 24 38 e8 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_52_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.52.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.52.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 26 instructions, picblockhash 0xa2013cb6b3b99a90
        $b0 = { 8d 81 22 59 fd ff 83 f8 21 41 0f 97 c0 8d 91 cb 48 fd ff 83 fa 0a 0f 97 c2 89 cb 81 e3 fe ff 1f 00 81 fb 1e b8 02 00 66 0f 6e c1 66 0f 70 c0 00 66 0f fe 05 ?? ?? ?? ?? 0f 95 c0 66 0f ef 05 ?? ?? ?? ?? 66 0f 6f 0d ?? ?? ?? ?? 66 0f 66 c8 0f 50 f9 40 80 ff 01 b3 01 80 db ff 44 20 c2 20 c2 81 f9 f0 01 0e 00 0f 92 c0 20 d0 20 d8 }
        // 21 instructions, picblockhash 0x16111f816cd3b104
        $b1 = { 41 57 41 56 56 57 53 48 83 ec 20 49 89 d7 49 89 ce 8a 5a 39 31 c9 31 d2 80 fb 01 0f 95 c2 b8 00 00 00 00 48 19 c0 48 09 d0 80 fb 01 48 0f 44 c1 48 83 c0 01 48 83 f8 02 73 ?? }
        // 17 instructions, picblockhash 0x246895c1707e7cfc
        $b2 = { 41 83 e6 1f 41 c1 e6 06 41 83 e7 3f 45 09 f7 48 83 c6 fd 41 81 c7 00 fc 00 00 41 0f b7 d7 44 09 ea 81 c2 00 00 01 00 48 89 f9 e8 ?? ?? ?? ?? 48 8b 4f 08 48 8b 47 10 48 89 ca 48 29 c2 48 39 f2 73 ?? }
        // 16 instructions, picblockhash 0x1db6cbd802a5d705
        $b3 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 28 49 89 d7 48 89 cb 48 8b 8c 24 b0 00 00 00 48 8b ac 24 a8 00 00 00 48 89 ea 48 29 ca 76 ?? }
        // 16 instructions, picblockhash 0x01016bafb9659d5c
        $b4 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 58 48 89 ce 48 8b 3a 4c 8b 6a 08 0f b7 6a 10 4c 8d 74 24 40 4c 8d 64 24 28 eb ?? }
        // 15 instructions, picblockhash 0x04d5d11cba1a7820
        $b5 = { 48 0f a4 c2 08 48 c1 e0 08 0f b6 cb 48 09 c1 48 89 c8 48 83 c4 38 5b 5d 5f 5e 41 5c 41 5d 41 5e 41 5f c3 }
    condition:
        3 of them
}

rule rustc_std_1_53_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.53.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.53.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 29 instructions, picblockhash 0xbe1f99dfe8d734d1
        $b0 = { c6 44 24 4e 00 c6 44 24 4f 00 0f 10 47 10 48 8b 4f 20 48 8d 74 24 4e 48 89 b4 24 88 00 00 00 48 89 84 24 90 00 00 00 48 8d 44 24 4f 48 89 84 24 98 00 00 00 0f 11 84 24 a0 00 00 00 48 89 8c 24 b0 00 00 00 48 8d 44 24 60 48 89 84 24 b8 00 00 00 48 8d 84 24 88 00 00 00 48 89 44 24 70 48 8d 05 ?? ?? ?? ?? 48 8b 4a 08 31 d2 48 83 e9 01 48 0f 43 d1 48 89 44 24 78 48 89 54 24 68 48 8d 44 24 70 48 89 44 24 50 48 8d 4c 24 68 48 8d 54 24 50 e8 ?? ?? ?? ?? 80 7c 24 4f 00 74 ?? }
        // 22 instructions, picblockhash 0xfea81d7293a3141a
        $b1 = { 48 85 c9 48 8d 15 ?? ?? ?? ?? 48 0f 45 d1 b9 09 00 00 00 48 0f 45 c8 48 89 54 24 40 48 89 4c 24 48 48 8d 44 24 40 48 89 44 24 30 48 8d 05 ?? ?? ?? ?? 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 c7 44 24 58 02 00 00 00 48 c7 44 24 60 00 00 00 00 48 8d 44 24 30 48 89 44 24 70 48 c7 44 24 78 01 00 00 00 48 8d 4c 24 50 e8 ?? ?? ?? ?? f0 48 83 2e 01 75 ?? }
        // 21 instructions, picblockhash 0x4fbc18d9c451f47f
        $b2 = { 49 83 c6 03 48 8b 07 41 83 e7 3f 41 c1 e7 18 89 d9 c1 e1 0a 81 e1 00 00 3f 00 44 09 f9 c1 eb 04 81 e3 00 3f 00 00 09 cb 8d 0c 2b 81 c1 f0 80 80 80 89 0c 10 48 8b 47 08 48 8b 57 10 48 83 c2 04 48 89 57 10 48 29 d0 48 39 f0 72 ?? }
        // 17 instructions, picblockhash 0x422f12b91ebb0e52
        $b3 = { 48 8b 47 20 48 89 44 24 50 48 c7 44 24 58 00 00 00 00 48 8b 44 24 60 48 8b 50 08 48 c7 84 24 98 00 00 00 04 00 00 00 48 c7 44 24 70 02 00 00 00 c7 44 24 30 00 00 00 00 c7 44 24 20 00 00 00 00 48 8d 4c 24 50 4c 8d 84 24 88 00 00 00 4c 8d 4c 24 70 e8 ?? ?? ?? ?? 48 8b 4f 18 88 01 48 8b 44 24 50 48 83 40 08 01 }
        // 17 instructions, picblockhash 0xfff9c4859d6a63df
        $b4 = { 41 57 41 56 41 54 56 57 55 53 48 83 ec 20 4c 89 c6 49 89 d6 48 89 cf 48 8b 09 48 8b 57 10 45 31 e4 b8 00 00 00 00 48 83 fa 03 72 ?? }
        // 15 instructions, picblockhash 0x3602f798ee3e4c47
        $b5 = { 48 85 f6 48 8d 0d ?? ?? ?? ?? 48 8d 35 ?? ?? ?? ?? 48 0f 48 f1 41 bc 01 00 00 00 04 fe 3c 03 0f b6 c0 b9 03 00 00 00 0f 42 c8 0f b6 c1 48 8d 0d ?? ?? ?? ?? 48 63 04 81 48 01 c8 ff e0 }
    condition:
        3 of them
}

rule rustc_std_1_55_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.55.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.55.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 14 instructions, picblockhash 0x2f8f7d66cad4b66a
        $b0 = { 41 57 41 56 41 54 56 57 55 53 48 83 ec 70 49 89 cc 48 8b 09 4c 89 e0 48 85 c9 48 0f 44 c1 0f 84 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0xc4c4541d8ca49319
        $b1 = { 41 57 41 56 56 57 53 48 83 ec 40 48 89 ce 4c 8b 59 08 48 8b 49 10 4c 39 d9 0f 83 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0xde5c2c005a042a66
        $b2 = { 48 8b 0e 48 c7 41 28 00 00 00 00 48 89 41 30 0f 28 05 ?? ?? ?? ?? 0f 11 41 38 c6 41 48 00 48 83 c4 20 5e e9 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0xe10bbd455c6b5b73
        $b3 = { 49 8b 4c 24 18 41 8b 54 24 20 4c 89 44 24 30 4c 89 4c 24 38 48 89 44 24 40 48 89 4c 24 48 89 54 24 50 48 8d 4c 24 30 e8 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0x2c68ebddda303ac4
        $b4 = { 41 0f b6 6c 02 01 49 8d 1c 03 48 83 c3 02 49 89 5c 24 10 8d 5d d0 48 83 c0 01 80 fb 0a 72 ?? }
        // 8 instructions, picblockhash 0xc43360ce61ccf10b
        $b5 = { 41 0f b6 2c 01 49 8d 3c 03 48 83 c7 02 49 89 7c 24 10 8d 7d d0 48 83 c0 01 40 80 ff 0a 72 ?? }
    condition:
        3 of them
}

rule rustc_std_1_56_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.56.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.56.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 31 instructions, picblockhash 0xdbe85283854fef2f
        $b0 = { 8d 81 22 59 fd ff 83 f8 22 0f 93 c0 8d 91 cb 48 fd ff 83 fa 0b 0f 93 c2 20 c2 89 c8 25 fe ff 1f 00 3d 1e b8 02 00 0f 95 c0 8d 99 5e 31 fd ff 83 fb 0e 0f 93 c3 20 c3 20 d3 8d 81 1f 14 fd ff 3d 1f 0c 00 00 0f 93 c0 8d 91 e2 05 fd ff 81 fa e2 05 00 00 41 0f 93 c0 41 20 c0 8d 81 b5 ec fc ff 3d b5 ed 0a 00 0f 93 c2 44 20 c2 20 da 81 f9 f0 01 0e 00 0f 92 c0 20 d0 }
        // 16 instructions, picblockhash 0x35d333fec0682b47
        $b1 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 81 ec f8 06 00 00 48 89 d5 8a 19 88 5c 24 55 48 8d 8c 24 20 02 00 00 e8 ?? ?? ?? ?? 83 bc 24 20 02 00 00 01 75 ?? }
        // 9 instructions, picblockhash 0x49b4fb308c559744
        $b2 = { 41 56 56 57 53 49 89 c8 4c 8b 12 48 8b 4a 08 48 85 c9 74 ?? }
        // 9 instructions, picblockhash 0x8e86ad4d9e986d71
        $b3 = { 41 57 41 56 56 57 53 48 81 ec a0 00 00 00 49 89 ce 4d 85 c9 74 ?? }
        // 9 instructions, picblockhash 0x5279df717e0b6517
        $b4 = { 0f b6 18 48 83 c0 01 80 e3 c0 31 ff 80 fb 80 40 0f 95 c7 48 01 fa 48 39 e8 75 ?? }
        // 9 instructions, picblockhash 0xe109207475a44df3
        $b5 = { 41 56 56 57 53 48 83 ec 28 48 89 ce 48 8b 09 48 69 7e 10 e8 00 00 00 66 0f 1f 84 00 00 00 00 00 }
    condition:
        3 of them
}

rule rustc_std_1_58_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.58.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.58.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 21 instructions, picblockhash 0x6ec6290dcf7c16e7
        $b0 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 58 4c 8d 79 10 4c 8d 52 ff 48 8d 41 d0 48 89 44 24 38 48 8d 41 30 48 89 44 24 30 b8 03 00 00 00 48 29 d0 48 89 44 24 28 41 b9 01 00 00 00 45 31 e4 eb ?? }
        // 20 instructions, picblockhash 0xddefbf966846314a
        $b1 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 78 48 89 54 24 48 48 89 4c 24 30 49 8b 58 20 49 8b 70 28 48 8b 46 20 48 89 d9 ba 22 00 00 00 48 89 c7 ff d0 84 c0 74 ?? }
        // 9 instructions, picblockhash 0x3f593ba17f61c44b
        $b2 = { 41 8a 5c 24 38 89 d8 34 01 41 88 44 24 38 4d 8b 44 24 28 49 8b 04 24 4d 8b 4c 24 08 4d 85 c0 74 ?? }
        // 9 instructions, picblockhash 0xccd583e7a5be3aeb
        $b3 = { 42 0f b6 4c 09 03 41 83 e3 07 41 c1 e3 12 41 c1 e0 06 83 e1 3f 44 09 c1 44 09 d9 81 f9 00 00 11 00 0f 84 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x71c5a543c123676d
        $b4 = { 48 8d 70 20 0f 10 40 20 0f 10 48 30 0f 11 48 10 0f 11 00 48 83 c3 ff 48 89 f0 48 39 da 74 ?? }
        // 9 instructions, picblockhash 0xcd6f8b1aff45b10e
        $b5 = { 0f b6 48 03 83 e6 07 c1 e6 12 41 c1 e3 06 83 e1 3f 44 09 d9 09 f1 81 f9 00 00 11 00 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_59_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.59.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.59.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 35 instructions, picblockhash 0x7f28400fd42f2335
        $b0 = { c6 44 24 2c 00 c7 44 24 28 00 00 00 00 e8 ?? ?? ?? ?? 48 89 c6 48 8b 40 10 48 8b 4e 18 48 83 c1 ff 48 85 c0 48 8d 15 ?? ?? ?? ?? 48 0f 45 d0 b8 09 00 00 00 48 0f 45 c1 48 89 54 24 58 48 89 44 24 60 48 8d 44 24 58 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 44 24 28 48 89 44 24 30 c6 44 24 38 04 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 c7 44 24 70 02 00 00 00 48 c7 44 24 78 00 00 00 00 48 8d 44 24 48 48 89 84 24 88 00 00 00 48 c7 84 24 90 00 00 00 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 30 4c 8d 44 24 68 e8 ?? ?? ?? ?? 8a 4c 24 38 84 c0 74 ?? }
        // 30 instructions, picblockhash 0xb528a9d794ab4fed
        $b1 = { c6 44 24 34 00 c7 44 24 30 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 48 c7 84 24 98 00 00 00 01 00 00 00 48 c7 84 24 a0 00 00 00 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 b0 00 00 00 48 c7 84 24 b8 00 00 00 00 00 00 00 48 8d 84 24 90 00 00 00 48 89 84 24 80 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 88 00 00 00 48 8d 44 24 30 48 89 44 24 38 c6 44 24 40 04 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 c7 44 24 58 02 00 00 00 48 c7 44 24 60 00 00 00 00 48 8d 84 24 80 00 00 00 48 89 44 24 70 48 c7 44 24 78 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 38 4c 8d 44 24 50 e8 ?? ?? ?? ?? 8a 4c 24 40 84 c0 74 ?? }
        // 27 instructions, picblockhash 0x95fde8bb5876484a
        $b2 = { c6 44 24 2c 00 c7 44 24 28 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 c7 84 24 88 00 00 00 01 00 00 00 48 c7 84 24 90 00 00 00 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 a0 00 00 00 48 c7 84 24 a8 00 00 00 00 00 00 00 48 8d 84 24 80 00 00 00 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 c7 44 24 58 02 00 00 00 48 c7 44 24 60 00 00 00 00 48 8d 44 24 40 48 89 44 24 70 48 c7 44 24 78 01 00 00 00 48 8d 4c 24 28 48 8d 54 24 50 e8 ?? ?? ?? ?? 48 89 44 24 30 48 89 54 24 38 3c 04 74 ?? }
        // 27 instructions, picblockhash 0x22e7a35252941fc2
        $b3 = { 56 57 48 81 ec 88 00 00 00 c6 44 24 24 00 c7 44 24 20 00 00 00 00 48 89 4c 24 40 48 8d 44 24 40 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 44 24 20 48 89 44 24 28 c6 44 24 30 04 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 02 00 00 00 48 c7 44 24 68 00 00 00 00 48 8d 44 24 48 48 89 44 24 78 48 c7 84 24 80 00 00 00 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 28 4c 8d 44 24 58 e8 ?? ?? ?? ?? 8a 4c 24 30 84 c0 74 ?? }
        // 24 instructions, picblockhash 0x7b1c0c138f8e5b04
        $b4 = { 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 88 5c 24 58 48 8d 44 24 58 48 89 44 24 68 48 8d 05 ?? ?? ?? ?? 48 89 44 24 70 48 8d 05 ?? ?? ?? ?? 48 89 44 24 28 48 c7 44 24 30 01 00 00 00 48 c7 44 24 38 00 00 00 00 4c 89 74 24 48 48 c7 44 24 50 01 00 00 00 48 8d 54 24 28 48 89 f1 ff d7 48 89 c6 48 89 d7 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 89 7c 24 30 48 89 74 24 28 40 80 fe 04 74 ?? }
        // 22 instructions, picblockhash 0x9ca9abd83ba313a0
        $b5 = { 4c 8b 62 58 48 8b 7a 10 48 8b 42 40 48 89 44 24 60 4c 8b 6a 28 48 8b 4a 38 4c 89 d8 48 29 c8 48 89 44 24 40 4b 8d 04 18 48 89 44 24 30 4c 01 c1 48 89 4c 24 48 49 8d 43 ff 48 89 44 24 58 4c 89 c0 4c 29 e8 48 89 44 24 50 4b 8d 2c 07 4c 89 64 24 28 4d 89 c6 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_60_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.60.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.60.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 36 instructions, picblockhash 0x74adad70fc6cba1c
        $b0 = { c6 44 24 24 00 c7 44 24 20 00 00 00 00 e8 ?? ?? ?? ?? 48 89 c6 48 8b 40 10 48 8b 4e 18 48 83 c1 ff 48 85 c0 48 8d 15 ?? ?? ?? ?? 48 0f 45 d0 b8 09 00 00 00 48 0f 45 c1 48 89 54 24 48 48 89 44 24 50 48 8d 44 24 48 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 8d 44 24 20 48 89 44 24 28 48 8d 7c 24 30 48 c7 44 24 30 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 02 00 00 00 48 c7 44 24 68 00 00 00 00 48 8d 44 24 38 48 89 44 24 78 48 c7 84 24 80 00 00 00 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 28 4c 8d 44 24 58 e8 ?? ?? ?? ?? 48 8b 4c 24 30 84 c0 74 ?? }
        // 31 instructions, picblockhash 0x4da5267401949dcc
        $b1 = { c6 44 24 34 00 c7 44 24 30 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 88 00 00 00 48 c7 84 24 90 00 00 00 01 00 00 00 48 c7 84 24 98 00 00 00 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 a8 00 00 00 48 c7 84 24 b0 00 00 00 00 00 00 00 48 8d 84 24 88 00 00 00 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 8d 44 24 30 48 89 44 24 38 4c 8d 74 24 40 48 c7 44 24 40 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 c7 44 24 50 02 00 00 00 48 c7 44 24 58 00 00 00 00 48 8d 44 24 78 48 89 44 24 68 48 c7 44 24 70 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 38 4c 8d 44 24 48 e8 ?? ?? ?? ?? 48 8b 4c 24 40 84 c0 74 ?? }
        // 28 instructions, picblockhash 0xeb327349e74d8eb1
        $b2 = { 56 57 48 81 ec 88 00 00 00 c6 44 24 2c 00 c7 44 24 28 00 00 00 00 48 89 4c 24 40 48 8d 44 24 40 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 44 24 28 48 89 44 24 30 48 8d 74 24 38 48 c7 44 24 38 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 02 00 00 00 48 c7 44 24 68 00 00 00 00 48 8d 44 24 48 48 89 44 24 78 48 c7 84 24 80 00 00 00 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 30 4c 8d 44 24 58 e8 ?? ?? ?? ?? 48 8b 4c 24 38 84 c0 74 ?? }
        // 26 instructions, picblockhash 0x5d20eee15f38bad7
        $b3 = { c6 44 24 24 00 c7 44 24 20 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 70 48 c7 44 24 78 01 00 00 00 48 c7 84 24 80 00 00 00 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 48 c7 84 24 98 00 00 00 00 00 00 00 48 8d 44 24 70 48 89 44 24 30 48 8d 05 ?? ?? ?? ?? 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 c7 44 24 48 02 00 00 00 48 c7 44 24 50 00 00 00 00 48 8d 44 24 30 48 89 44 24 60 48 c7 44 24 68 01 00 00 00 48 8d 4c 24 20 48 8d 54 24 40 e8 ?? ?? ?? ?? 48 89 44 24 28 48 85 c0 74 ?? }
        // 24 instructions, picblockhash 0x949cdccbd250871b
        $b4 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 81 ec 58 04 00 00 48 89 4c 24 20 31 db 4c 8d 64 24 58 41 b8 00 04 00 00 4c 89 e1 31 d2 e8 ?? ?? ?? ?? 48 c7 44 24 28 02 00 00 00 0f 57 c0 0f 11 44 24 30 bd 00 02 00 00 41 bd 02 00 00 00 4c 8d 7c 24 28 48 81 fd 01 02 00 00 73 ?? }
        // 23 instructions, picblockhash 0xe3c592b6c3d9526c
        $b5 = { 41 57 41 56 41 54 56 57 53 48 81 ec e8 00 00 00 4c 89 c0 48 89 ce c7 44 24 60 00 00 00 00 66 c7 44 24 64 00 00 c7 44 24 54 00 00 00 00 0f 57 c0 0f 29 44 24 40 48 c7 44 24 58 07 00 00 00 c6 44 24 60 01 4c 8d 44 24 40 48 89 d1 48 89 c2 e8 ?? ?? ?? ?? 48 89 d7 48 85 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_61_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.61.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.61.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 13 instructions, picblockhash 0x36c9d087105145a5
        $b0 = { 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 44 24 28 48 c7 44 24 30 01 00 00 00 48 c7 44 24 38 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 c7 44 24 50 00 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 28 e8 ?? ?? ?? ?? eb ?? }
        // 12 instructions, picblockhash 0x08e9fabb1530ed44
        $b1 = { c7 44 24 38 00 00 00 00 b8 ff ff ff ff 48 39 c6 41 b8 ff ff ff ff 44 0f 42 c6 48 c7 44 24 20 00 00 00 00 4c 8d 4c 24 38 48 89 f9 48 89 da e8 ?? ?? ?? ?? 85 c0 74 ?? }
        // 11 instructions, picblockhash 0x894ca193c6cdafc0
        $b2 = { 0f 10 44 24 28 0f 10 4c 24 38 0f 11 48 20 0f 11 40 10 0f 28 05 ?? ?? ?? ?? 0f 11 00 48 83 c4 70 5b 5f 5e c3 }
        // 9 instructions, picblockhash 0x173f4b45f1799ce5
        $b3 = { 48 89 4c 24 38 48 89 4c 24 58 48 89 44 24 78 48 8d 4c 24 20 48 8d 54 24 38 e8 ?? ?? ?? ?? 48 8b 4c 24 28 48 85 c9 74 ?? }
        // 9 instructions, picblockhash 0x3e1b7fd7891c037b
        $b4 = { 48 8b 4b 30 48 01 f1 4c 89 e2 4d 89 e8 e8 ?? ?? ?? ?? 4c 01 ee 48 89 73 40 31 c0 eb ?? }
        // 8 instructions, picblockhash 0x14d7ea3ac7084447
        $b5 = { 48 8b 4b 30 48 01 f9 4c 89 e2 49 89 f0 e8 ?? ?? ?? ?? 48 01 f7 48 89 7b 40 e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_64_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.64.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.64.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 32 instructions, picblockhash 0x5c7feeb64b22ebeb
        $b0 = { 56 48 83 ec 50 48 89 d6 48 89 4c 24 40 48 83 c1 08 48 89 4c 24 48 48 8b 4a 20 48 8b 42 28 48 8d 15 ?? ?? ?? ?? 41 b8 09 00 00 00 ff 50 18 48 89 74 24 30 88 44 24 38 c6 44 24 39 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 74 24 30 4c 8d 4c 24 40 41 b8 0b 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 4c 8d 4c 24 48 41 b8 09 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 80 7c 24 39 00 8a 44 24 38 74 ?? }
        // 22 instructions, picblockhash 0x055e397712ee8139
        $b1 = { 56 48 83 ec 40 48 89 d6 48 89 4c 24 38 48 8b 4a 20 48 8b 42 28 48 8d 15 ?? ?? ?? ?? 41 b8 0d 00 00 00 ff 50 18 48 89 74 24 28 88 44 24 30 c6 44 24 31 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 28 4c 8d 4c 24 38 41 b8 04 00 00 00 e8 ?? ?? ?? ?? 80 7c 24 31 00 8a 44 24 30 74 ?? }
        // 19 instructions, picblockhash 0x17defdc67ce7e7c3
        $b2 = { 48 83 c0 01 48 89 44 24 40 48 8b 4e 20 48 8b 46 28 48 8d 15 ?? ?? ?? ?? 41 b8 04 00 00 00 ff 50 18 48 89 74 24 28 88 44 24 38 48 c7 44 24 30 00 00 00 00 c6 44 24 39 00 4c 8d 05 ?? ?? ?? ?? 48 8d 4c 24 28 48 8d 54 24 40 e8 ?? ?? ?? ?? 48 8b 44 24 30 8a 5c 24 38 48 85 c0 74 ?? }
        // 15 instructions, picblockhash 0x51e5a8bbce1c5ed9
        $b3 = { 89 44 24 54 48 8d 44 24 54 48 89 84 24 a0 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 a8 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 60 48 c7 44 24 68 01 00 00 00 48 c7 44 24 70 00 00 00 00 48 8d 84 24 a0 00 00 00 48 89 84 24 80 00 00 00 48 c7 84 24 88 00 00 00 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 60 e8 ?? ?? ?? ?? }
        // 13 instructions, picblockhash 0xcbb3e39186cab8fe
        $b4 = { 48 89 74 24 30 48 c7 44 24 38 01 00 00 00 49 83 fe 01 0f 94 44 24 68 48 c7 44 24 60 03 00 00 00 48 8d 54 24 60 48 8b 8c 24 90 00 00 00 48 8b 84 24 98 00 00 00 ff 50 20 48 8b 44 24 60 48 89 44 24 38 48 8d 4c 24 30 e8 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0x01755c1f54086445
        $b5 = { 48 8d 05 ?? ?? ?? ?? 48 89 44 24 60 48 c7 44 24 68 01 00 00 00 48 c7 44 24 70 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 c7 84 24 88 00 00 00 00 00 00 00 48 8d 4c 24 60 48 8b 94 24 30 01 00 00 e8 ?? ?? ?? ?? 0f 0b }
    condition:
        3 of them
}

rule rustc_std_1_65_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.65.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.65.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 34 instructions, picblockhash 0xe399b64708699ac6
        $b0 = { 41 57 41 56 41 54 56 57 53 48 81 ec 88 00 00 00 4d 89 c7 49 89 d4 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 44 24 28 48 8d 05 ?? ?? ?? ?? 48 89 44 24 30 48 89 4c 24 38 48 89 44 24 40 48 89 54 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 04 00 00 00 48 c7 44 24 68 00 00 00 00 48 8d 44 24 28 48 89 44 24 78 48 c7 84 24 80 00 00 00 03 00 00 00 4c 8d 74 24 58 4c 89 e1 4c 89 f2 41 ff d0 48 85 c0 74 ?? }
        // 33 instructions, picblockhash 0x992dc57ea7166fd0
        $b1 = { 89 54 24 30 4c 89 4c 24 48 48 8b b4 24 00 01 00 00 48 89 74 24 50 48 89 f1 e8 ?? ?? ?? ?? 48 89 c5 c7 44 24 34 00 00 00 00 48 8d 54 24 34 48 89 f1 e8 ?? ?? ?? ?? 49 89 c5 83 7c 24 34 01 49 83 dd 00 48 89 f1 e8 ?? ?? ?? ?? 48 8d 4c 24 50 48 89 4c 24 58 48 89 4c 24 60 4c 89 6c 24 68 48 89 c1 48 89 44 24 40 48 89 44 24 70 48 8d 44 24 58 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 8d 44 24 60 48 89 84 24 88 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 48 85 ed 0f 84 ?? ?? ?? ?? }
        // 28 instructions, picblockhash 0x152ff5e7213acaf6
        $b2 = { c6 44 24 2c 00 c7 44 24 28 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 70 48 c7 44 24 78 01 00 00 00 48 c7 84 24 80 00 00 00 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 48 c7 84 24 98 00 00 00 00 00 00 00 48 8d 44 24 70 48 89 44 24 30 48 8d 05 ?? ?? ?? ?? 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 c7 44 24 48 02 00 00 00 48 c7 44 24 50 00 00 00 00 48 8d 44 24 30 48 89 44 24 60 48 c7 44 24 68 01 00 00 00 48 8d 4c 24 28 48 8d 54 24 40 e8 ?? ?? ?? ?? 48 89 c1 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 25 instructions, picblockhash 0x0a1077449eb339d4
        $b3 = { e8 ?? ?? ?? ?? 48 c1 e0 20 48 83 c8 02 48 89 44 24 28 48 8d 44 24 28 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 44 24 24 48 89 44 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 8d 05 ?? ?? ?? ?? 48 89 44 24 60 48 c7 44 24 68 02 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 70 48 c7 44 24 78 02 00 00 00 48 8d 44 24 40 48 89 84 24 80 00 00 00 48 c7 84 24 88 00 00 00 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 60 e8 ?? ?? ?? ?? 0f 0b }
        // 20 instructions, picblockhash 0xba86d787f8786c99
        $b4 = { e8 ?? ?? ?? ?? c6 44 24 27 00 48 8d 44 24 27 48 89 44 24 58 48 8d 05 ?? ?? ?? ?? 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 28 48 c7 44 24 30 01 00 00 00 48 c7 44 24 38 00 00 00 00 4c 89 74 24 48 48 c7 44 24 50 01 00 00 00 48 8d 54 24 28 4c 89 e1 41 ff d7 48 89 c3 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 85 db 74 ?? }
        // 20 instructions, picblockhash 0xb5a017605015f6ba
        $b5 = { e8 ?? ?? ?? ?? c6 44 24 27 01 48 8d 44 24 27 48 89 44 24 58 48 8d 05 ?? ?? ?? ?? 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 28 48 c7 44 24 30 01 00 00 00 48 c7 44 24 38 00 00 00 00 4c 89 74 24 48 48 c7 44 24 50 01 00 00 00 48 8d 54 24 28 4c 89 e1 41 ff d7 48 89 c3 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 85 db 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_66_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.66.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.66.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 34 instructions, picblockhash 0x3963ab4cba5c33f4
        $b0 = { 41 57 41 56 41 54 56 57 53 48 81 ec 88 00 00 00 4d 89 c4 49 89 d7 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 44 24 28 48 8d 05 ?? ?? ?? ?? 48 89 44 24 30 48 89 4c 24 38 48 89 44 24 40 48 89 54 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 04 00 00 00 48 c7 44 24 68 00 00 00 00 48 8d 44 24 28 48 89 44 24 78 48 c7 84 24 80 00 00 00 03 00 00 00 49 8b 70 48 48 8d 54 24 58 4c 89 f9 ff d6 48 85 c0 74 ?? }
        // 33 instructions, picblockhash 0x4e7e8532746fe540
        $b1 = { 89 54 24 30 4c 89 4c 24 48 48 8b b4 24 00 01 00 00 48 89 74 24 50 48 89 f1 e8 ?? ?? ?? ?? 48 89 c3 c7 44 24 34 00 00 00 00 48 8d 54 24 34 48 89 f1 e8 ?? ?? ?? ?? 49 89 c4 83 7c 24 34 01 49 83 dc 00 48 89 f1 e8 ?? ?? ?? ?? 48 8d 4c 24 50 48 89 4c 24 58 48 89 4c 24 60 4c 89 64 24 68 48 89 c1 48 89 44 24 40 48 89 44 24 70 48 8d 44 24 58 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 8d 44 24 60 48 89 84 24 88 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 48 85 db 74 ?? }
        // 21 instructions, picblockhash 0x7a9494cf11cca3cd
        $b2 = { 89 44 24 2c 48 8d 44 24 28 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 8d 4c 24 2c 48 89 4c 24 70 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 44 24 30 48 c7 44 24 38 02 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 c7 44 24 48 02 00 00 00 48 8d 44 24 60 48 89 44 24 50 48 c7 44 24 58 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 30 e8 ?? ?? ?? ?? 0f 0b }
        // 20 instructions, picblockhash 0x85fca2fefd4f6d2c
        $b3 = { 0f b6 05 ?? ?? ?? ?? 48 8b 46 48 88 5c 24 27 48 8d 4c 24 27 48 89 4c 24 28 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 30 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 38 48 c7 44 24 40 01 00 00 00 48 c7 44 24 48 00 00 00 00 48 8d 4c 24 28 48 89 4c 24 58 48 c7 44 24 60 01 00 00 00 48 8d 54 24 38 4c 89 f1 ff d0 48 89 c6 40 84 ff 75 ?? }
        // 16 instructions, picblockhash 0x86a7da560ecaf414
        $b4 = { 89 44 24 2c 48 8d 44 24 2c 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 c7 44 24 50 01 00 00 00 48 c7 44 24 58 00 00 00 00 48 8d 44 24 38 48 89 44 24 68 48 c7 44 24 70 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 48 e8 ?? ?? ?? ?? eb ?? }
        // 15 instructions, picblockhash 0xd233a6ecee26fd8e
        $b5 = { 48 89 d9 ba 04 00 00 00 45 31 c0 e8 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 44 24 30 48 c7 44 24 38 01 00 00 00 48 c7 44 24 40 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 c7 44 24 58 00 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 30 e8 ?? ?? ?? ?? 0f 0b }
    condition:
        3 of them
}

rule rustc_std_1_69_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.69.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.69.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 33 instructions, picblockhash 0xee61ffeef0e0d3f2
        $b0 = { 56 57 48 83 ec 48 48 89 d6 48 89 cf 48 8d 41 08 48 89 44 24 40 48 8b 0a 48 8b 42 08 48 8d 15 ?? ?? ?? ?? 41 b8 09 00 00 00 ff 50 18 48 89 74 24 30 88 44 24 38 c6 44 24 39 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 74 24 30 41 b8 0b 00 00 00 48 89 f1 49 89 f9 e8 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 4c 8d 4c 24 40 41 b8 09 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 80 7c 24 39 00 0f b6 44 24 38 74 ?? }
        // 24 instructions, picblockhash 0x4078a2ceed6b97c4
        $b1 = { 48 c1 e3 04 48 c1 e1 04 41 0f 10 04 1b 0f 29 44 24 20 41 0f 10 04 0b 41 0f 11 04 1b 0f 28 44 24 20 41 0f 11 04 0b 48 89 c1 48 c1 e1 0d 48 31 c1 48 89 c8 48 c1 e8 07 48 31 c8 48 89 c1 48 c1 e1 11 48 31 c1 4c 21 d1 31 c0 48 39 d1 48 0f 43 c2 49 83 c8 01 49 39 d0 73 ?? }
        // 24 instructions, picblockhash 0x6575be927e883766
        $b2 = { 49 c1 e1 04 48 c1 e1 04 43 0f 10 04 0b 0f 29 44 24 20 41 0f 10 04 0b 43 0f 11 04 0b 0f 28 44 24 20 41 0f 11 04 0b 48 89 f1 48 c1 e1 0d 48 31 f1 48 89 ce 48 c1 ee 07 48 31 ce 48 89 f0 48 c1 e0 11 48 31 f0 48 89 c1 4c 21 d1 31 ff 48 39 d1 48 0f 43 fa 48 39 d3 0f 83 ?? ?? ?? ?? }
        // 21 instructions, picblockhash 0x72cb6c7bfeb75a60
        $b3 = { 56 57 53 48 83 ec 40 48 89 d0 48 89 ce 48 89 54 24 20 48 8d 54 24 28 41 0f 10 00 0f 11 44 24 28 49 8b 48 10 48 89 4c 24 38 44 0f b6 46 20 45 31 c9 80 7e 18 02 4c 0f 45 ce 48 89 c1 e8 ?? ?? ?? ?? 89 c3 80 7e 18 02 74 ?? }
        // 15 instructions, picblockhash 0x7d77cbc31a589743
        $b4 = { 41 57 41 56 41 54 56 57 53 48 83 ec 28 48 89 d7 49 89 cf 48 8b 0a 48 8b 72 08 4c 8b 42 10 45 31 d2 49 39 f0 73 ?? }
        // 14 instructions, picblockhash 0x8baf6a3ac722ec32
        $b5 = { c0 e0 03 44 00 c8 04 08 0f b6 c0 f6 f3 0f b6 c4 28 c3 45 31 db 84 c0 0f b6 c3 41 0f 44 c3 0f b6 c0 48 29 c6 73 ?? }
    condition:
        3 of them
}

rule rustc_std_1_70_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.70.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.70.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 35 instructions, picblockhash 0xe959a6b6c3758e2f
        $b0 = { 48 81 ec b8 00 00 00 e8 ?? ?? ?? ?? 89 44 24 34 c6 44 24 2c 00 c7 44 24 28 00 00 00 00 48 8d 44 24 34 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 05 ?? ?? ?? ?? 48 89 84 24 98 00 00 00 48 c7 84 24 a0 00 00 00 01 00 00 00 48 c7 84 24 88 00 00 00 00 00 00 00 48 8d 44 24 48 48 89 84 24 a8 00 00 00 48 c7 84 24 b0 00 00 00 01 00 00 00 48 8d 84 24 88 00 00 00 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 c7 44 24 70 02 00 00 00 48 c7 44 24 58 00 00 00 00 48 8d 44 24 38 48 89 44 24 78 48 c7 84 24 80 00 00 00 01 00 00 00 48 8d 4c 24 28 48 8d 54 24 58 e8 ?? ?? ?? ?? 48 89 c1 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 34 instructions, picblockhash 0x732577bac5145791
        $b1 = { 41 57 41 56 41 54 56 57 53 48 81 ec 88 00 00 00 4d 89 c6 48 89 d3 49 89 cf 48 8b 01 48 8b 49 08 49 8b 57 10 48 89 44 24 28 48 8d 05 ?? ?? ?? ?? 48 89 44 24 30 48 89 4c 24 38 48 89 44 24 40 48 89 54 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 c7 44 24 70 04 00 00 00 48 c7 44 24 58 00 00 00 00 48 8d 44 24 28 48 89 44 24 78 48 c7 84 24 80 00 00 00 03 00 00 00 4d 8b 60 48 48 8d 54 24 58 48 89 d9 41 ff d4 48 85 c0 74 ?? }
        // 33 instructions, picblockhash 0xd22d2f511dfd36e9
        $b2 = { 89 54 24 3c 4c 89 4c 24 50 48 8b b4 24 10 01 00 00 48 89 74 24 60 48 89 f1 e8 ?? ?? ?? ?? 49 89 c7 c7 44 24 38 00 00 00 00 48 8d 54 24 38 48 89 f1 e8 ?? ?? ?? ?? 49 89 c6 83 7c 24 38 01 49 83 de 00 48 89 f1 e8 ?? ?? ?? ?? 48 8d 4c 24 60 48 89 4c 24 68 48 89 4c 24 70 4c 89 b4 24 98 00 00 00 48 89 c1 48 89 44 24 48 48 89 84 24 a0 00 00 00 48 8d 44 24 68 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 8d 44 24 70 48 89 84 24 88 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 4d 85 ff 0f 84 ?? ?? ?? ?? }
        // 33 instructions, picblockhash 0xf304f6a509f37129
        $b3 = { 56 57 48 83 ec 48 48 89 d6 48 89 cf 48 8d 41 08 48 89 44 24 40 48 8b 0a 48 8b 42 08 48 8d 15 ?? ?? ?? ?? 41 b8 09 00 00 00 ff 50 18 48 89 74 24 30 88 44 24 38 c6 44 24 39 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 74 24 30 41 b8 0b 00 00 00 48 89 f1 49 89 f9 e8 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 4c 8d 4c 24 40 41 b8 09 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 80 7c 24 39 00 0f b6 4c 24 38 74 ?? }
        // 27 instructions, picblockhash 0x7cb877d3c6e58359
        $b4 = { 41 57 41 56 41 54 56 57 53 48 81 ec b8 02 00 00 44 89 cb 4d 89 c6 49 89 d7 48 89 ce 48 b8 00 00 00 00 07 00 00 00 48 89 44 24 3c 66 c7 44 24 4c 00 00 48 c7 44 24 44 00 00 00 00 48 c7 44 24 28 00 00 00 00 48 c7 44 24 30 01 00 00 00 44 89 c8 0d 00 00 00 02 89 44 24 38 4c 8d 44 24 28 48 89 d1 4c 89 f2 e8 ?? ?? ?? ?? 48 89 d7 48 85 c0 0f 84 ?? ?? ?? ?? }
        // 25 instructions, picblockhash 0x130cfd8329c38488
        $b5 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 81 ec d8 00 00 00 4c 89 cb 48 89 d7 48 89 ce 4c 8b 52 58 48 8b 4a 70 0f b6 aa 99 00 00 00 31 d2 40 80 fd 08 0f 94 c2 48 89 c8 4c 29 d0 48 8d 04 d0 48 83 c0 04 4d 89 c1 49 29 c1 0f 82 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_71_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.71.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.71.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 33 instructions, picblockhash 0x59808fa20a4aa47f
        $b0 = { 41 56 56 57 53 48 81 ec 88 00 00 00 4c 89 c7 48 89 d6 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 44 24 20 48 8d 05 ?? ?? ?? ?? 48 89 44 24 28 48 89 4c 24 30 48 89 44 24 38 48 89 54 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 04 00 00 00 48 c7 44 24 78 00 00 00 00 48 8d 44 24 20 48 89 44 24 68 48 c7 44 24 70 03 00 00 00 4d 8b 70 48 48 8d 54 24 58 48 89 f1 41 ff d6 48 89 44 24 50 48 85 c0 74 ?? }
        // 27 instructions, picblockhash 0x7e1fc46418fc4709
        $b1 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 81 ec e8 01 00 00 49 89 d6 49 89 cf 48 8b 84 24 50 02 00 00 48 8b 48 30 41 8b 51 48 48 8d 81 d0 00 00 00 48 89 8c 24 e8 00 00 00 48 81 c1 c0 00 00 00 48 89 94 24 40 01 00 00 c1 ea 10 89 94 24 34 01 00 00 66 83 fa 05 0f 93 44 24 5f 48 0f 43 c8 48 89 8c 24 e0 01 00 00 4d 8b 66 20 4d 39 c4 0f 8e ?? ?? ?? ?? }
        // 25 instructions, picblockhash 0xc6972f98030c5389
        $b2 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 81 ec d8 00 00 00 4c 89 cb 48 89 d7 48 89 ce 4c 8b 52 30 48 8b 4a 38 0f b6 6a 49 31 d2 40 80 fd 08 0f 94 c2 48 89 c8 4c 29 d0 48 8d 04 d0 48 83 c0 04 4d 89 c1 49 29 c1 0f 82 ?? ?? ?? ?? }
        // 25 instructions, picblockhash 0x2edb2d8ea221146e
        $b3 = { 48 83 ec 78 e8 ?? ?? ?? ?? 89 44 24 2c c6 44 24 24 00 c7 44 24 20 00 00 00 00 48 8d 44 24 2c 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 c7 44 24 50 02 00 00 00 48 c7 44 24 68 00 00 00 00 48 8d 44 24 38 48 89 44 24 58 48 c7 44 24 60 01 00 00 00 48 8d 4c 24 20 48 8d 54 24 48 e8 ?? ?? ?? ?? 48 89 44 24 30 48 8d 4c 24 30 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 23 instructions, picblockhash 0x74caf8b4d5e2080d
        $b4 = { 41 57 41 56 41 54 56 57 53 48 81 ec c8 00 00 00 4c 89 c0 48 89 ce c7 44 24 58 00 00 00 00 66 c7 44 24 5c 00 00 c7 44 24 38 00 00 00 00 0f 57 c0 0f 11 44 24 40 48 c7 44 24 50 07 00 00 00 c6 44 24 58 01 4c 8d 44 24 38 48 89 d1 48 89 c2 e8 ?? ?? ?? ?? 48 89 d7 48 85 c0 74 ?? }
        // 23 instructions, picblockhash 0xd31b64b4faae345f
        $b5 = { 48 89 44 24 50 48 89 4c 24 58 48 8d 44 24 50 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 44 24 28 48 89 44 24 30 48 c7 44 24 38 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 60 48 c7 44 24 68 02 00 00 00 48 8d 44 24 40 48 89 44 24 70 48 c7 44 24 78 01 00 00 00 48 c7 84 24 80 00 00 00 00 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 30 4c 8d 44 24 60 e8 ?? ?? ?? ?? 48 8b 4c 24 38 84 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_72_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.72.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.72.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 32 instructions, picblockhash 0x45fde26e76996969
        $b0 = { 4c 89 4c 24 50 48 8b b4 24 10 01 00 00 48 89 74 24 60 48 89 f1 e8 ?? ?? ?? ?? 49 89 c4 c7 44 24 3c 00 00 00 00 48 8d 54 24 3c 48 89 f1 e8 ?? ?? ?? ?? 49 89 c6 83 7c 24 3c 01 49 83 de 00 48 89 f1 e8 ?? ?? ?? ?? 48 8d 4c 24 60 48 89 4c 24 68 48 89 4c 24 70 4c 89 b4 24 98 00 00 00 48 89 c1 48 89 44 24 48 48 89 84 24 a0 00 00 00 48 8d 44 24 68 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 8d 44 24 70 48 89 84 24 88 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 4d 85 e4 0f 84 ?? ?? ?? ?? }
        // 31 instructions, picblockhash 0x9f33722a301e9f1b
        $b1 = { 41 0f b7 14 0e 66 0f 6e ea 41 0f b7 54 0e 02 66 0f 6e f2 66 0f db ea 66 0f db f2 66 0f 60 e8 66 0f 61 e8 0f 57 ff f3 0f 10 fd 66 0f 60 f0 66 0f 61 f0 45 0f 57 c0 f3 44 0f 10 c6 66 44 0f 6f cc 66 44 0f f3 cf 66 0f 73 d5 20 66 0f 6f fc 66 0f f3 fd f2 41 0f 10 f9 66 0f 56 df 66 0f 6f ec 66 41 0f f3 e8 66 0f 73 d6 20 66 0f 6f fc 66 0f f3 fe f2 0f 10 fd 66 0f 56 cf 48 83 c1 04 48 39 c8 0f 85 ?? ?? ?? ?? }
        // 31 instructions, picblockhash 0x52c5be985ef08c36
        $b2 = { 48 8b 5a 38 4c 8b 72 58 4b 8d 3c 08 48 8b 6a 20 4c 8b 62 08 4c 8b 7a 18 4d 89 ca 4d 29 fa 4c 89 54 24 50 4d 89 cd 49 83 c5 ff 41 0f 92 c2 48 89 7c 24 30 4c 89 6c 24 60 49 01 fd 4c 89 ef 4c 89 6c 24 38 4d 39 dd 40 0f 93 c7 4d 01 c7 4c 89 7c 24 58 44 08 d7 40 88 7c 24 2f 4d 89 c2 4d 29 e2 49 ff c2 4c 89 54 24 48 4a 8d 3c 06 49 89 df 4d 89 c2 48 89 6c 24 40 }
        // 31 instructions, picblockhash 0x49c8bdee4c5147c5
        $b3 = { 45 0f b7 04 0e 66 41 0f 6e e8 45 0f b7 44 0e 02 66 41 0f 6e f0 66 0f db ea 66 0f db f2 66 0f 60 e8 66 0f 61 e8 0f 57 ff f3 0f 10 fd 66 0f 60 f0 66 0f 61 f0 45 0f 57 c0 f3 44 0f 10 c6 66 44 0f 6f cc 66 44 0f f3 cf 66 0f 73 d5 20 66 0f 6f fc 66 0f f3 fd f2 41 0f 10 f9 66 0f 56 df 66 0f 6f ec 66 41 0f f3 e8 66 0f 73 d6 20 66 0f 6f fc 66 0f f3 fe f2 0f 10 fd 66 0f 56 cf 48 83 c1 04 48 39 ca 0f 85 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0x3449fef937e2e532
        $b4 = { 48 89 f8 4c 89 f9 48 8b 57 e0 4d 8b 47 e0 4c 39 c2 41 bf 00 00 00 00 4d 19 ff 4c 39 c2 bf 00 00 00 00 48 83 d7 ff 49 c1 e7 05 49 01 cf 48 c1 e7 05 48 01 c7 4c 39 c2 48 89 f8 49 0f 42 c7 0f 10 00 0f 10 48 10 41 0f 11 4d 10 41 0f 11 45 00 4d 39 e7 76 ?? }
        // 20 instructions, picblockhash 0xc0ee7cdc83ba6035
        $b5 = { 41 56 56 57 53 48 83 ec 68 48 89 4c 24 20 48 c7 44 24 28 00 00 00 00 0f 10 02 0f 10 4a 10 0f 10 52 20 0f 29 54 24 50 0f 29 4c 24 40 0f 29 44 24 30 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 20 4c 8d 44 24 30 e8 ?? ?? ?? ?? 48 8b 4c 24 28 84 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_73_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.73.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.73.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 37 instructions, picblockhash 0xb26414649d60c09e
        $b0 = { 48 8b 03 48 8b 4b 08 49 89 d2 48 8b 53 10 4c 8b 43 18 4c 8b 4b 20 4c 89 4e 20 4c 8b 4b 28 4c 89 4e 28 48 89 56 10 4c 89 46 18 48 89 06 48 89 4e 08 41 0f 10 02 41 0f 10 4a 10 41 0f 10 52 20 0f 29 94 24 b0 00 00 00 0f 29 8c 24 a0 00 00 00 0f 29 84 24 90 00 00 00 0f 10 07 0f 10 4f 10 0f 10 57 20 0f 10 5f 30 0f 29 84 24 c0 00 00 00 0f 29 8c 24 d0 00 00 00 0f 29 94 24 e0 00 00 00 0f 29 9c 24 f0 00 00 00 0f 10 47 40 0f 29 84 24 00 01 00 00 48 8b 47 50 48 89 84 24 10 01 00 00 48 83 c6 30 48 8d 94 24 90 00 00 00 41 b8 88 00 00 00 48 89 f1 e8 ?? ?? ?? ?? e9 ?? ?? ?? ?? }
        // 28 instructions, picblockhash 0xb60ee5955b2e13aa
        $b1 = { 48 01 c2 48 89 84 24 a0 00 00 00 48 89 94 24 a8 00 00 00 48 8d 84 24 c0 00 00 00 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 44 24 2c 48 89 44 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 8d 84 24 a0 00 00 00 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 8d 44 24 30 48 89 44 24 70 48 8d 05 ?? ?? ?? ?? 48 89 44 24 78 48 8d 8c 24 90 00 00 00 48 89 8c 24 80 00 00 00 48 89 84 24 88 00 00 00 48 c7 44 24 20 05 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d bc 24 c8 00 00 00 4c 8d 4c 24 40 41 b8 05 00 00 00 e9 ?? ?? ?? ?? }
        // 27 instructions, picblockhash 0xb9d2b0aec8331fa4
        $b2 = { 56 57 48 81 ec 98 00 00 00 48 8b b4 24 d0 00 00 00 48 89 4c 24 28 48 89 54 24 30 4c 89 44 24 38 4c 89 4c 24 40 48 8d 44 24 28 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 44 24 38 48 89 44 24 58 48 8d 05 ?? ?? ?? ?? 48 89 44 24 60 48 c7 44 24 20 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 7c 24 68 4c 8d 4c 24 48 41 b8 02 00 00 00 48 89 f9 e8 ?? ?? ?? ?? 48 89 f9 48 89 f2 e8 ?? ?? ?? ?? 0f 0b }
        // 24 instructions, picblockhash 0x5d1922a04898e3d8
        $b3 = { 56 57 48 81 ec 88 00 00 00 4c 89 c6 48 89 4c 24 28 48 89 54 24 30 48 8d 44 24 28 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 8d 4c 24 30 48 89 4c 24 48 48 89 44 24 50 48 c7 44 24 20 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 7c 24 58 4c 8d 4c 24 38 41 b8 02 00 00 00 48 89 f9 e8 ?? ?? ?? ?? 48 89 f9 48 89 f2 e8 ?? ?? ?? ?? 0f 0b }
        // 24 instructions, picblockhash 0xbd9d20b0dc673961
        $b4 = { 49 8b 46 10 48 8d 48 10 48 89 44 24 20 48 83 c0 14 48 8d 15 ?? ?? ?? ?? 48 89 54 24 28 48 89 4c 24 30 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 38 48 89 44 24 40 48 89 4c 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 03 00 00 00 48 c7 44 24 78 00 00 00 00 48 8d 44 24 20 48 89 44 24 68 48 c7 44 24 70 03 00 00 00 4c 8d 44 24 58 48 89 f9 48 89 da e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x8fdf87b2da60cd1a
        $b5 = { 48 8d 84 24 b0 00 00 00 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 8c 24 b8 00 00 00 48 89 4c 24 50 48 89 44 24 58 48 8d 44 24 30 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 8d 8c 24 90 00 00 00 48 89 4c 24 70 48 89 44 24 78 48 c7 44 24 20 04 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d bc 24 c8 00 00 00 4c 8d 4c 24 40 41 b8 04 00 00 00 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_74_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.74.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.74.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 17 instructions, picblockhash 0x8ba2911acdfd65a1
        $b0 = { c6 44 24 3c 00 c7 44 24 38 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 c7 44 24 58 01 00 00 00 48 8d 44 24 30 48 89 44 24 60 0f 57 c0 0f 11 44 24 68 48 8d 4c 24 38 48 8d 54 24 50 e8 ?? ?? ?? ?? 48 89 c1 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 17 instructions, picblockhash 0x5496c873802d7766
        $b1 = { 0f b6 41 3a 0f b6 51 38 44 0f b6 41 39 48 89 74 24 20 48 89 7c 24 28 44 88 64 24 30 0f 28 44 24 70 0f 28 8c 24 80 00 00 00 0f 11 44 24 31 0f 11 4c 24 41 48 8b 8c 24 8f 00 00 00 48 89 4c 24 50 88 44 24 5a 88 54 24 58 44 88 44 24 59 80 fa 02 0f 85 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0x0d3487ba8fa3e739
        $b2 = { 48 89 44 24 20 48 8d 4c 24 20 e8 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 c7 44 24 28 01 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 30 0f 57 c0 0f 11 44 24 38 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 20 e8 ?? ?? ?? ?? 0f 0b }
        // 14 instructions, picblockhash 0xfa8401ef3e660ceb
        $b3 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 81 ec b8 00 00 00 48 8b 31 48 8b 79 08 44 0f b6 61 10 49 83 fc 06 74 ?? }
        // 12 instructions, picblockhash 0x6113e88062208a67
        $b4 = { 4c 8b 06 48 c7 44 24 38 01 00 00 00 0f 57 c0 0f 11 44 24 40 48 8d 15 ?? ?? ?? ?? 48 8d 7c 24 38 48 89 f9 e8 ?? ?? ?? ?? 48 8b 44 24 48 48 89 43 10 0f 10 44 24 38 0f 11 03 }
        // 11 instructions, picblockhash 0x0c8db4681f3e790b
        $b5 = { 44 20 d3 48 8b 6c 24 40 4c 8d 04 2a 49 83 c0 02 4c 89 44 24 68 48 01 ea 48 83 c2 08 48 89 54 24 60 48 83 c5 04 41 80 fc 05 0f 82 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_75_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.75.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.75.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 23 instructions, picblockhash 0x39e0af1942475714
        $b0 = { 41 88 2f 31 c0 4c 39 43 f0 0f 92 c0 44 8d 75 01 4c 39 43 e0 45 88 34 07 49 11 c7 8d 45 02 41 88 07 31 c0 4c 39 43 d0 0f 92 c0 48 83 c6 04 83 c5 03 41 88 2c 07 4c 39 43 c0 49 11 c7 48 8d 43 c0 48 89 f5 48 89 c3 48 39 f7 75 ?? }
        // 22 instructions, picblockhash 0x8a84601a526ac20c
        $b1 = { 0f b6 42 ff 48 f7 d0 48 c1 e0 04 41 0f 10 03 0f 29 44 24 30 41 0f 10 04 02 41 0f 11 03 0f 28 44 24 30 41 0f 11 04 02 0f b6 42 fe 48 83 c2 fe 48 f7 d0 48 c1 e0 04 41 0f 10 43 10 0f 29 44 24 30 41 0f 10 04 02 41 0f 11 43 10 0f 28 44 24 30 41 0f 11 04 02 49 83 c3 20 48 39 d5 72 ?? }
        // 22 instructions, picblockhash 0x617856c912e1417c
        $b2 = { 48 3b 44 24 58 0f 93 c3 4c 89 e8 48 c1 e0 04 4c 8d 24 06 0f 10 06 0f 29 84 24 80 00 00 00 0f 10 04 06 0f 11 06 0f 28 84 24 80 00 00 00 0f 11 04 06 4d 39 fd 4c 89 f9 49 0f 42 cd 48 c1 ea 03 48 39 d1 40 0f 93 c5 4c 8d 34 06 49 83 c6 10 49 ff cf 4d 39 fd 73 ?? }
        // 21 instructions, picblockhash 0x4db905437a9f9ca0
        $b3 = { 41 0f b6 41 ff 48 c1 e0 04 41 0f 10 04 03 0f 29 44 24 30 41 0f 10 42 f0 41 0f 11 04 03 0f 28 44 24 30 41 0f 11 42 f0 41 0f b6 41 fe 49 83 c1 fe 48 c1 e0 04 4d 8d 6a e0 41 0f 10 04 03 0f 29 44 24 30 41 0f 10 42 e0 41 0f 11 04 03 0f 28 44 24 30 41 0f 11 42 e0 4d 89 ea 4c 39 ca 72 ?? }
        // 20 instructions, picblockhash 0x5f617d1bac5d7bb5
        $b4 = { 89 da 41 88 1c 24 4c 39 06 49 83 dc ff 8d 7a 01 41 88 3c 24 4c 39 46 10 49 83 dc ff 8d 7a 02 4c 39 46 20 41 88 3c 24 49 83 dc ff 48 83 c3 04 83 c2 03 41 88 14 24 4c 39 46 30 49 83 dc ff 48 83 c6 40 48 39 d8 75 ?? }
        // 18 instructions, picblockhash 0x532da6cd1f9ab5f3
        $b5 = { 0f b6 42 01 48 ff c2 48 c1 e0 04 41 0f b6 c9 48 f7 d1 48 c1 e1 04 41 0f 10 04 03 41 0f 11 04 0a 44 0f b6 4d 01 48 ff c5 4d 89 ce 49 f7 d6 4c 89 f1 48 c1 e1 04 41 0f 10 04 0a 41 0f 11 04 03 48 ff ce 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_76_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.76.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.76.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 23 instructions, picblockhash 0xaf306d08ce50ad99
        $b0 = { 41 88 2f 31 d2 49 39 46 f0 0f 92 c2 8d 5d 01 49 39 46 e0 41 88 1c 17 49 11 d7 8d 55 02 41 88 17 31 d2 49 39 46 d0 0f 92 c2 48 83 c6 04 8d 5d 03 41 88 1c 17 49 39 46 c0 49 11 d7 49 8d 5e c0 48 89 f5 49 89 de 48 39 f7 75 ?? }
        // 20 instructions, picblockhash 0xada30d900cbd4947
        $b1 = { 89 da 41 88 1c 24 48 39 06 49 83 dc ff 8d 7a 01 41 88 3c 24 48 39 46 10 49 83 dc ff 8d 7a 02 48 39 46 20 41 88 3c 24 49 83 dc ff 48 83 c3 04 83 c2 03 41 88 14 24 48 39 46 30 49 83 dc ff 48 83 c6 40 49 39 d9 75 ?? }
        // 18 instructions, picblockhash 0x786c80c2a2b9c5f1
        $b2 = { 41 0f b6 49 01 49 ff c1 48 c1 e1 04 41 0f b6 d0 48 f7 d2 48 c1 e2 04 41 0f 10 04 0b 41 0f 11 04 12 44 0f b6 45 01 48 ff c5 4c 89 c2 48 f7 d2 49 89 d6 49 c1 e6 04 43 0f 10 04 32 41 0f 11 04 0b 48 ff ce 75 ?? }
        // 16 instructions, picblockhash 0xb7d02b2a90c73e5f
        $b3 = { 4c 89 ea 48 c1 ea 04 4d 39 e1 0f 92 c3 4c 39 fd 40 0f 92 c6 40 08 de 48 8d 7a 80 40 84 f6 48 89 d3 48 0f 45 df 4d 39 e1 4c 0f 42 c7 4c 0f 43 f3 40 84 f6 75 ?? }
        // 15 instructions, picblockhash 0x2660eee7ebabad0a
        $b4 = { 4c 89 74 24 70 4c 89 44 24 78 41 0f b6 09 48 c1 e1 04 49 8b 1c 0b 49 8b 7c 0b 08 44 0f b6 45 00 4c 89 c2 48 f7 d2 49 89 d6 49 c1 e6 04 43 0f 10 04 32 41 0f 11 04 0b 48 83 fe 01 0f 84 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0x25dae0381c9d3292
        $b5 = { 4d 39 e1 ba 00 00 00 00 49 0f 44 d6 48 c1 e2 04 49 01 d3 4c 89 c2 48 f7 da 4c 39 fd b9 00 00 00 00 48 0f 45 d1 48 c1 e2 04 49 01 d2 49 81 fd 10 10 00 00 0f 82 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_77_2_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.77.2 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.77.2"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 23 instructions, picblockhash 0x03c20df8a9f17b90
        $b0 = { 40 88 2e 31 d2 49 39 44 24 f0 0f 92 c2 8d 5d 01 49 39 44 24 e0 88 1c 16 48 11 d6 8d 55 02 88 16 31 d2 49 39 44 24 d0 0f 92 c2 49 83 c6 04 8d 5d 03 88 1c 16 49 39 44 24 c0 48 11 d6 49 8d 5c 24 c0 4c 89 f5 49 89 dc 4c 39 f7 75 ?? }
        // 18 instructions, picblockhash 0x6ce6d63917316d05
        $b1 = { 41 0f b6 49 01 49 ff c1 48 c1 e1 04 41 0f b6 d0 48 f7 d2 48 c1 e2 04 41 0f 10 04 0b 41 0f 11 04 12 44 0f b6 45 01 48 ff c5 4c 89 c2 48 f7 d2 49 89 d4 49 c1 e4 04 43 0f 10 04 22 41 0f 11 04 0b 48 ff cb 75 ?? }
        // 18 instructions, picblockhash 0x48e870d8bdd8e110
        $b2 = { 49 89 d0 49 8b 0f 31 d2 31 c0 49 3b 08 0f 93 c2 0f 92 c1 4d 89 c1 4d 0f 42 cf 41 0f 10 01 41 0f 10 49 10 41 0f 11 4c 24 10 41 0f 11 04 24 49 83 c4 20 48 c1 e2 05 4c 01 c2 4c 39 ea 0f 83 ?? ?? ?? ?? }
        // 16 instructions, picblockhash 0x66c98f633bec0454
        $b3 = { 4c 89 ea 48 c1 ea 04 4d 39 f9 0f 92 c3 48 39 f5 40 0f 92 c7 40 08 df 48 8d 5a 80 40 84 ff 49 89 d6 4c 0f 45 f3 4d 39 f9 4c 0f 42 c3 4d 0f 43 e6 40 84 ff 75 ?? }
        // 15 instructions, picblockhash 0xdc23e9ccc70118bc
        $b4 = { 4c 89 64 24 70 4c 89 44 24 78 41 0f b6 09 48 c1 e1 04 4d 8b 34 0b 49 8b 7c 0b 08 44 0f b6 45 00 4c 89 c2 48 f7 d2 49 89 d4 49 c1 e4 04 43 0f 10 04 22 41 0f 11 04 0b 48 83 fb 01 0f 84 ?? ?? ?? ?? }
        // 15 instructions, picblockhash 0xc4017980fab8e6ef
        $b5 = { 8d 90 00 36 65 c4 48 83 f9 02 0f 43 d0 89 d0 c1 e8 09 48 69 c0 83 4b 04 00 48 c1 e8 27 49 01 c0 69 c0 00 ca 9a 3b 29 c2 48 8b 03 8b 4b 08 49 89 f9 49 29 c1 72 ?? }
    condition:
        3 of them
}

rule rustc_std_1_78_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.78.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.78.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 33 instructions, picblockhash 0x479fa78edbdaeeeb
        $b0 = { 41 0f 10 47 40 0f 29 84 24 a0 00 00 00 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 41 0f 10 5f 30 0f 29 9c 24 90 00 00 00 0f 29 94 24 80 00 00 00 0f 29 4c 24 70 0f 29 44 24 60 48 8b 03 48 8d 4c 24 60 48 89 8c 24 e8 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 8c 24 f0 00 00 00 48 c7 44 24 28 02 00 00 00 48 c7 44 24 38 02 00 00 00 48 c7 44 24 48 00 00 00 00 48 b9 20 00 00 00 04 00 00 00 48 89 4c 24 50 c6 44 24 58 03 48 8d 0d ?? ?? ?? ?? 48 89 8c 24 b8 00 00 00 48 c7 84 24 c0 00 00 00 01 00 00 00 48 8d 4c 24 28 48 89 8c 24 d8 00 00 00 48 c7 84 24 e0 00 00 00 01 00 00 00 48 8d 8c 24 e8 00 00 00 48 89 8c 24 c8 00 00 00 48 c7 84 24 d0 00 00 00 01 00 00 00 48 8b 48 20 48 8b 50 28 4c 8d 84 24 b8 00 00 00 }
        // 33 instructions, picblockhash 0xde40376ebc5239d6
        $b1 = { c1 e3 10 41 09 df 49 c1 e7 20 4c 09 fd 66 0f 6e c6 4c 8b 4c 24 38 4c 8b 54 24 40 4c 29 e7 48 01 7a 10 48 c7 01 00 00 00 00 44 88 59 08 48 89 ea 48 c1 ea 30 88 51 0f 48 89 ea 48 c1 ea 20 66 89 51 0d 89 69 09 48 89 41 10 4c 89 71 18 48 8b 84 24 e8 00 00 00 48 89 41 20 4c 89 49 28 4c 89 51 30 4c 89 69 38 48 8b 44 24 48 48 89 41 40 44 88 41 48 0f b6 44 24 26 88 41 49 66 0f 7e c0 66 89 41 4a e9 ?? ?? ?? ?? }
        // 31 instructions, picblockhash 0xe8237903749543c2
        $b2 = { 48 8b 44 24 50 0f 10 00 0f 10 48 10 0f 10 50 20 0f 29 94 24 90 00 00 00 0f 29 8c 24 80 00 00 00 0f 29 44 24 70 48 8b 43 50 48 89 84 24 f0 00 00 00 0f 10 43 40 0f 29 84 24 e0 00 00 00 0f 10 03 0f 10 4b 10 0f 10 53 20 0f 10 5b 30 0f 29 9c 24 d0 00 00 00 0f 29 94 24 c0 00 00 00 0f 29 8c 24 b0 00 00 00 0f 29 84 24 a0 00 00 00 f3 0f 6f 07 f3 0f 6f 4f 10 0f 10 57 20 48 8b 4c 24 58 f3 0f 7f 01 f3 0f 7f 49 10 0f 11 51 20 48 83 c1 30 48 8d 54 24 70 41 b8 88 00 00 00 e8 ?? ?? ?? ?? e9 ?? ?? ?? ?? }
        // 28 instructions, picblockhash 0xaceb2a44b3280f20
        $b3 = { 48 8b 4e 28 48 8b 11 31 c9 48 83 f8 01 0f 95 c1 48 8d 05 ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? 4c 0f 45 c0 4c 89 44 24 40 48 89 4c 24 48 48 89 5c 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 8d 44 24 40 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 8d 05 ?? ?? ?? ?? 48 89 44 24 70 48 c7 44 24 78 03 00 00 00 48 c7 84 24 90 00 00 00 00 00 00 00 48 8d 44 24 50 48 89 84 24 80 00 00 00 48 c7 84 24 88 00 00 00 02 00 00 00 48 8b 4a 20 48 8b 52 28 4c 8d 44 24 70 e8 ?? ?? ?? ?? }
        // 26 instructions, picblockhash 0x5053eee3e519bd8f
        $b4 = { 41 0f 10 47 40 0f 29 84 24 a0 00 00 00 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 41 0f 10 5f 30 0f 29 9c 24 90 00 00 00 0f 29 94 24 80 00 00 00 0f 29 4c 24 70 0f 29 44 24 60 48 8b 03 48 8d 4c 24 60 48 89 8c 24 b8 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 8c 24 c0 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 28 48 c7 44 24 30 01 00 00 00 48 c7 44 24 48 00 00 00 00 48 8d 8c 24 b8 00 00 00 48 89 4c 24 38 48 c7 44 24 40 01 00 00 00 48 8b 48 20 48 8b 50 28 4c 8d 44 24 28 e9 ?? ?? ?? ?? }
        // 25 instructions, picblockhash 0xc8b8e08f86a0f5cd
        $b5 = { 48 8d 4b 18 48 89 8c 24 b8 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 8c 24 c0 00 00 00 48 c7 44 24 60 02 00 00 00 48 c7 44 24 70 00 00 00 00 48 c7 44 24 78 04 00 00 00 48 c7 84 24 80 00 00 00 00 00 00 00 48 c7 84 24 88 00 00 00 20 00 00 00 c6 84 24 90 00 00 00 03 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 28 48 c7 44 24 30 02 00 00 00 4c 8d 64 24 60 4c 89 64 24 48 48 c7 44 24 50 01 00 00 00 4c 8d ac 24 b8 00 00 00 4c 89 6c 24 38 48 c7 44 24 40 01 00 00 00 48 8b 48 20 48 8b 50 28 4c 8d 44 24 28 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_79_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.79.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.79.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 39 instructions, picblockhash 0x3f206f9e19b6b36c
        $b0 = { 48 c1 e0 38 44 0f b6 45 d0 49 c1 e0 30 49 09 c0 4d 89 e7 44 0f b6 65 c8 49 c1 e4 28 4d 09 c4 44 0f b6 45 c0 49 c1 e0 20 4d 09 e0 48 8b 45 b8 c1 e0 18 4c 09 c0 44 0f b6 45 b0 41 c1 e0 10 49 09 c0 48 8b 45 f8 c1 e0 08 44 0f b7 e0 4d 09 c4 45 0f b6 c7 4d 09 e0 4c 89 01 48 89 71 08 48 89 79 10 48 89 59 18 4c 89 71 20 48 8b 45 f0 48 89 41 28 4c 89 69 30 48 8b 45 e8 48 89 41 38 4c 89 69 40 89 51 48 44 89 59 4c 44 89 51 50 66 44 89 49 54 e9 ?? ?? ?? ?? }
        // 24 instructions, picblockhash 0xf569bf5989f85504
        $b1 = { 55 56 48 83 ec 78 48 8d 6c 24 70 c7 45 f8 00 00 00 00 c6 45 fc 00 48 8d 05 ?? ?? ?? ?? 48 89 45 b8 48 c7 45 c0 01 00 00 00 48 89 e8 48 89 45 c8 0f 57 c0 0f 11 45 d0 48 8d 45 f8 48 89 45 e8 48 8d 75 f0 48 c7 45 f0 00 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d e8 4c 8d 45 b8 e8 ?? ?? ?? ?? 48 8b 4d f0 84 c0 74 ?? }
        // 23 instructions, picblockhash 0xd63d9e74949e9b74
        $b2 = { 4d 39 d8 4d 0f 47 c8 4c 89 4d c0 48 8d 45 c0 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 45 e8 48 8d 45 60 48 89 45 f0 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 8d 4d d0 48 89 4d 00 48 89 45 08 48 8d 05 ?? ?? ?? ?? 48 89 45 30 48 c7 45 38 03 00 00 00 48 c7 45 50 00 00 00 00 48 8d 45 e0 48 89 45 40 48 c7 45 48 03 00 00 00 48 8d 4d 30 e8 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0x1a0153a6e3555f24
        $b3 = { 44 89 d6 d1 ee 81 e6 55 55 55 55 44 89 d7 29 f7 89 fe 81 e6 33 33 33 33 c1 ef 02 81 e7 33 33 33 33 01 f7 89 fe c1 ee 04 01 fe 81 e6 0f 0f 0f 0f 69 f6 01 01 01 01 c1 ee 18 83 fe 01 77 ?? }
        // 17 instructions, picblockhash 0x24bec1039f25c993
        $b4 = { 55 41 56 56 57 53 48 83 ec 30 48 8d 6c 24 30 48 89 cf 48 8b 72 20 48 8b 42 28 48 8b 40 20 48 89 f1 ba 27 00 00 00 49 89 c6 ff d0 84 c0 74 ?? }
        // 17 instructions, picblockhash 0x65f196c8f7eb22de
        $b5 = { 31 c0 31 c9 48 89 4d d0 31 c9 48 89 4d c8 31 c9 48 89 4d c0 31 c9 48 89 4d b8 31 c9 48 89 4d b0 45 31 ff 4d 89 e8 48 8b 4d f8 48 89 4d f0 48 8b 4d e8 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_80_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.80.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.80.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 21 instructions, picblockhash 0x6b0f3a81c17d9e08
        $b0 = { 4c 89 45 c0 48 8d 45 c0 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 45 e8 48 8d 45 60 48 89 45 f0 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 8d 4d d0 48 89 4d 00 48 89 45 08 48 8d 05 ?? ?? ?? ?? 48 89 45 30 48 c7 45 38 03 00 00 00 48 c7 45 50 00 00 00 00 48 8d 45 e0 48 89 45 40 48 c7 45 48 03 00 00 00 48 8d 4d 30 e8 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0x931bbcdfbbbe3bd8
        $b1 = { 48 8b 05 ?? ?? ?? ?? c7 45 00 00 00 00 00 48 8d 5e 10 49 89 e8 48 89 d9 31 d2 45 31 c9 e8 ?? ?? ?? ?? 89 45 fc 83 f8 01 0f 85 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0xad0dde65a419a808
        $b2 = { 48 89 45 40 48 89 4d 48 48 8d 45 40 48 89 45 b0 48 c7 45 b8 01 00 00 00 48 c7 45 c0 08 00 00 00 0f 57 c0 0f 11 45 c8 48 8d 45 b0 e9 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0xf7baec9aec8d62c9
        $b3 = { 55 56 57 48 83 ec 20 48 8d 6c 24 20 48 89 cf 48 8b 31 8b 4e 18 85 c9 74 ?? }
        // 9 instructions, picblockhash 0x7d28653c398d6c1d
        $b4 = { 0f b6 50 03 41 83 e0 07 41 c1 e0 12 41 c1 e2 06 83 e2 3f 44 09 d2 44 09 c2 81 fa 00 00 11 00 74 ?? }
        // 9 instructions, picblockhash 0x479a6d7fd681c85b
        $b5 = { 4c 8d 51 01 4d 39 e3 4c 0f 47 d2 4d 39 e1 4c 0f 47 c1 49 0f 46 d2 4c 89 c1 48 29 d1 76 ?? }
    condition:
        3 of them
}

rule rustc_std_1_81_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.81.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.81.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 124 instructions, picblockhash 0xe8f0924821aa74bd
        $b0 = { 48 8b 41 20 48 8b 51 60 45 31 db 45 31 d2 48 3b 01 41 0f 93 c3 41 0f 92 c2 45 31 c9 48 3b 51 40 41 0f 92 c1 41 c1 e2 05 4e 8d 24 11 41 c1 e3 05 4a 8d 14 19 44 89 c8 c1 e0 05 4c 8d 04 01 49 83 c0 40 41 83 f1 03 41 c1 e1 05 48 8b 44 01 40 4a 8b 3c 09 4e 8b 1c 19 4c 39 df 49 89 d6 4d 0f 42 f0 4a 3b 04 11 4d 0f 42 f4 4d 0f 42 e0 4c 89 65 30 4a 8d 04 09 4c 0f 42 c2 4c 39 df 48 0f 43 d0 48 89 55 28 4c 0f 42 c0 49 8b 00 49 3b 06 4d 89 f2 4d 0f 42 d0 4d 0f 42 c6 4d 89 f9 49 c1 e1 05 4a 8d 3c 09 4a 8b 44 09 20 45 31 ed 45 31 e4 48 8b 4d 38 4a 3b 04 09 48 8b 45 38 4a 8b 44 08 60 41 0f 93 c5 41 0f 92 c4 4c 89 7d 20 45 31 ff 48 8b 4d 38 4a 3b 44 09 40 41 0f 92 c7 41 c1 e4 05 41 c1 e5 05 4e 8d 1c 2f 44 89 f8 c1 e0 05 4c 8d 34 38 49 83 c6 40 41 83 f7 03 41 c1 e7 05 48 8b 54 07 40 49 8b 0c 3f 49 8b 44 3d 00 48 39 c1 4d 89 dd 4d 0f 42 ee 49 3b 14 3c 4a 8d 14 27 4c 0f 42 ea 49 0f 42 d6 4d 0f 42 f3 48 39 c1 48 8b 45 30 0f 10 00 0f 10 50 10 4a 8d 04 3f 4c 8b 7d 20 41 0f 10 0a 4c 0f 43 d8 41 0f 10 5a 10 4c 0f 42 f0 41 0f 10 20 41 0f 10 68 10 49 8b 06 49 3b 45 00 48 8b 4d 28 0f 10 31 4c 89 e8 49 0f 42 c6 0f 10 79 10 4d 0f 42 f5 44 0f 10 02 44 0f 10 4a 10 44 0f 10 10 44 0f 10 58 10 45 0f 10 26 45 0f 10 6e 10 45 0f 10 33 45 0f 10 7b 10 0f 11 56 10 0f 11 06 0f 11 5e 30 0f 11 4e 20 0f 11 6e 50 0f 11 66 40 0f 11 7e 70 0f 11 76 60 46 0f 11 4c 0e 10 46 0f 11 04 0e 46 0f 11 54 0e 20 46 0f 11 5c 0e 30 46 0f 11 64 0e 40 46 0f 11 6c 0e 50 46 0f 11 74 0e 60 46 0f 11 7c 0e 70 41 bd 04 00 00 00 eb ?? }
        // 116 instructions, picblockhash 0xee26c68893273240
        $b1 = { 48 8b 47 18 48 8b 4f 48 31 d2 45 31 c0 48 3b 07 0f 93 c2 41 0f 92 c0 4c 8d 4f 48 48 8d 47 30 48 3b 4f 30 4f 8d 14 40 4e 8d 3c d7 4c 8d 1c 52 48 89 c2 49 0f 42 d1 4e 8d 04 df 4c 0f 42 c8 48 8b 02 48 89 f9 49 8b 39 4e 8b 1c d9 4c 39 df 4d 89 c6 4c 0f 42 f2 4a 3b 04 d1 4d 0f 42 f7 4c 0f 42 fa 4c 89 7d 20 49 0f 42 d0 4c 39 df 4d 0f 43 c1 49 0f 42 d1 48 8b 02 49 3b 06 4c 89 f0 48 0f 42 c2 48 89 45 08 49 0f 42 d6 4a 8d 04 ed 00 00 00 00 4c 8d 0c 40 4c 89 6d 10 4e 8d 2c 09 4a 8b 44 09 18 4e 8b 5c 09 48 31 ff 45 31 f6 4a 3b 04 09 40 0f 93 c7 41 0f 92 c6 4e 8d 3c 09 49 83 c7 48 4a 8d 04 09 48 83 c0 30 4e 3b 5c 09 30 4b 8d 0c 76 48 8d 3c 7f 4d 8d 5c fd 00 49 89 c6 4d 0f 42 f7 4c 0f 42 f8 49 8b 07 49 8b 7c fd 00 48 39 f8 4d 89 dc 4d 0f 42 e6 4d 8b 16 4d 3b 54 cd 00 4d 8d 6c cd 00 4d 0f 42 e5 4d 0f 42 ee 4d 0f 42 f3 48 39 f8 48 8b 4d 20 48 8b 41 10 48 89 46 10 0f 10 01 0f 11 06 48 8b 4d 08 48 8b 41 10 48 89 46 28 0f 10 01 0f 11 46 18 48 8b 42 10 48 89 46 40 0f 10 02 4d 0f 43 df 0f 11 46 30 4d 0f 42 f7 49 8b 40 10 48 89 46 58 49 8b 06 49 3b 04 24 41 0f 10 00 4c 89 e0 49 0f 42 c6 0f 11 46 48 4d 0f 42 f4 49 8b 4d 10 4a 89 4c 0e 10 41 0f 10 45 00 4c 8b 6d 10 42 0f 11 04 0e 0f 10 00 48 8b 40 10 4a 89 44 0e 28 42 0f 11 44 0e 18 41 0f 10 06 49 8b 46 10 4a 89 44 0e 40 42 0f 11 44 0e 30 41 0f 10 03 49 8b 43 10 4a 89 44 0e 58 42 0f 11 44 0e 48 b9 04 00 00 00 e9 ?? ?? ?? ?? }
        // 27 instructions, picblockhash 0x56e2053a0a04d1e8
        $b2 = { 0f b6 05 ?? ?? ?? ?? 48 8b 03 48 8b 4b 08 48 8b 53 10 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 89 4d e0 48 8d 0d ?? ?? ?? ?? 48 89 4d e8 48 89 55 f0 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 04 00 00 00 48 c7 45 c0 00 00 00 00 48 8d 45 d0 48 89 45 b0 48 c7 45 b8 03 00 00 00 4d 8b 78 48 4c 8d 75 a0 48 89 f9 4c 89 f2 41 ff d7 48 89 45 00 48 85 c0 74 ?? }
        // 25 instructions, picblockhash 0x8dcc75590b29f2c0
        $b3 = { 55 41 57 41 56 41 54 56 57 53 48 81 ec f0 00 00 00 48 8d ac 24 80 00 00 00 4c 89 c0 48 89 ce c7 45 18 00 00 00 00 0f 57 c0 0f 11 45 20 c7 45 30 07 00 00 00 48 c7 45 34 00 00 00 00 66 c7 45 3c 00 00 c6 45 38 01 4c 8d 45 18 48 89 d1 48 89 c2 e8 ?? ?? ?? ?? 48 89 d7 48 85 c0 74 ?? }
        // 23 instructions, picblockhash 0x8c0f17f126ae3022
        $b4 = { 0f b6 45 30 41 88 c7 b8 00 00 00 00 48 19 c0 41 c1 e7 05 48 8b 55 20 4c 01 fa 44 0f b6 7d 28 44 88 ff c1 e7 05 49 01 f9 49 83 c2 20 41 0f 10 00 41 0f 10 48 10 41 0f 11 4b 10 41 0f 11 03 49 c1 e4 05 4d 01 e5 48 c1 e0 05 49 01 c6 49 83 c3 e0 48 ff c9 74 ?? }
        // 23 instructions, picblockhash 0xae1a7a0e25b658f1
        $b5 = { 0f b6 45 08 41 88 c7 4b 8d 04 7f 48 8d 0c c1 0f b6 45 20 41 88 c6 4b 8d 04 76 41 be 00 00 00 00 4d 19 f6 4d 8d 0c c1 49 83 c2 18 49 8b 40 10 49 89 43 10 41 0f 10 00 41 0f 11 03 4b 8d 44 6d 00 48 8d 14 c2 4b 8d 04 76 48 8d 3c c7 49 83 c3 e8 4c 8b 6d 10 49 ff cd 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_82_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.82.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.82.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 43 instructions, picblockhash 0x16a680c6fc70ed74
        $b0 = { 55 48 83 ec 20 48 8d 6c 24 20 45 31 c0 81 f9 ab 0e 01 00 41 0f 93 c0 89 c8 c1 e0 0b 41 c1 e0 04 4d 8d 48 08 48 8d 15 ?? ?? ?? ?? 46 8b 54 82 20 41 c1 e2 0b 41 39 c2 4d 0f 47 c8 4d 8d 41 04 46 8b 54 8a 10 41 c1 e2 0b 41 39 c2 4d 0f 47 c1 4d 8d 48 02 46 8b 54 82 08 41 c1 e2 0b 41 39 c2 4d 0f 47 c8 4d 8d 41 01 46 8b 54 8a 04 41 c1 e2 0b 41 39 c2 4d 0f 47 c1 4d 8d 50 01 46 8b 4c 82 04 41 c1 e1 0b 41 39 c1 4d 0f 47 d0 46 8b 04 92 41 c1 e0 0b 45 31 c9 41 39 c0 41 0f 94 c1 4d 11 d1 49 83 f9 20 0f 87 ?? ?? ?? ?? }
        // 43 instructions, picblockhash 0x98f5519450dfbfb6
        $b1 = { 55 48 83 ec 20 48 8d 6c 24 20 89 c8 c1 e0 0b 31 d2 81 f9 3b 19 01 00 41 b8 11 00 00 00 4c 0f 42 c2 4d 8d 48 09 48 8d 15 ?? ?? ?? ?? 46 8b 54 82 24 41 c1 e2 0b 41 39 c2 4d 0f 47 c8 4d 8d 41 04 46 8b 54 8a 10 41 c1 e2 0b 41 39 c2 4d 0f 47 c1 4d 8d 48 02 46 8b 54 82 08 41 c1 e2 0b 41 39 c2 4d 0f 47 c8 4d 8d 41 01 46 8b 54 8a 04 41 c1 e2 0b 41 39 c2 4d 0f 47 c1 4d 8d 50 01 46 8b 4c 82 04 41 c1 e1 0b 41 39 c1 4d 0f 47 d0 46 8b 04 92 41 c1 e0 0b 45 31 c9 41 39 c0 41 0f 94 c1 4d 11 d1 49 83 f9 22 0f 87 ?? ?? ?? ?? }
        // 28 instructions, picblockhash 0xb4ad9bba3a1e0a27
        $b2 = { 0f b6 05 ?? ?? ?? ?? 48 8b 03 48 8b 4b 08 48 8b 53 10 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 89 4d e0 48 8d 0d ?? ?? ?? ?? 48 89 4d e8 48 89 55 f0 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 04 00 00 00 48 c7 45 c0 00 00 00 00 48 8d 45 d0 48 89 45 b0 48 c7 45 b8 03 00 00 00 49 8b 70 48 4c 8d 75 a0 48 89 f9 4c 89 f2 ff d6 89 c1 83 e1 03 83 f9 01 75 ?? }
        // 18 instructions, picblockhash 0x21e3de86800d74e1
        $b3 = { c6 45 07 00 48 8d 45 07 48 89 45 a0 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 d0 48 c7 45 d8 01 00 00 00 48 c7 45 f0 00 00 00 00 4c 89 75 e0 48 c7 45 e8 01 00 00 00 48 8d 55 d0 48 89 f9 ff d6 89 c1 83 e1 03 83 f9 01 0f 85 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0xe67e21357dbd142f
        $b4 = { c6 45 07 01 48 8d 45 07 48 89 45 a0 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 d0 48 c7 45 d8 01 00 00 00 48 c7 45 f0 00 00 00 00 4c 89 75 e0 48 c7 45 e8 01 00 00 00 48 8d 55 d0 48 89 f9 ff d6 89 c1 83 e1 03 83 f9 01 0f 85 ?? ?? ?? ?? }
        // 16 instructions, picblockhash 0x2eb4af1138562bd1
        $b5 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 88 00 00 00 48 8d ac 24 80 00 00 00 48 89 d7 48 89 cb b1 01 31 c0 f0 0f b0 0d ?? ?? ?? ?? 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_83_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.83.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.83.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 20 instructions, picblockhash 0x30bdf18b93695438
        $b0 = { 48 89 c7 48 89 45 20 c7 45 10 00 00 00 00 c6 45 14 00 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 c7 45 e0 01 00 00 00 48 8d 45 30 48 89 45 e8 0f 57 c0 0f 11 45 f0 48 8d 4d 10 48 8d 55 d8 e8 ?? ?? ?? ?? 48 89 45 28 48 8d 4d 28 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 18 instructions, picblockhash 0xf8d3c2bd41a0b363
        $b1 = { c7 45 f0 00 00 00 00 c6 45 f4 00 48 8d 05 ?? ?? ?? ?? 48 89 45 c0 48 c7 45 c8 01 00 00 00 48 8d 45 f8 48 89 45 d0 0f 57 c0 0f 11 45 d8 48 8d 4d f0 48 8d 55 c0 e8 ?? ?? ?? ?? 48 89 45 b8 48 8d 4d b8 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 11 instructions, picblockhash 0x34adb9bbb74a5a0d
        $b2 = { 55 56 57 53 48 83 ec 38 48 8d 6c 24 30 89 d7 48 89 cb 8b 0d ?? ?? ?? ?? 85 c9 74 ?? }
        // 10 instructions, picblockhash 0x098f73f5d52f6a7e
        $b3 = { c6 45 08 01 48 8d 45 08 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 0d ?? ?? ?? ?? 4c 8d 0d ?? ?? ?? ?? 4c 8d 45 a8 31 d2 e8 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x0e4a7b2ffc98c3d1
        $b4 = { 48 8d 14 28 48 83 c2 b0 41 b8 14 00 00 00 49 29 c0 4c 89 44 24 28 48 89 54 24 20 41 b8 01 00 00 00 b2 01 45 31 c9 }
        // 9 instructions, picblockhash 0xc52fc6b50cb0d897
        $b5 = { 55 56 57 53 48 83 ec 68 48 8d 6c 24 60 8b 0d ?? ?? ?? ?? 85 c9 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_84_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.84.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.84.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 29 instructions, picblockhash 0x8daa32ef845b2d46
        $b0 = { 55 41 57 41 56 41 54 56 57 53 48 81 ec e0 02 00 00 48 8d ac 24 80 00 00 00 44 89 cb 4d 89 c6 49 89 d7 48 89 ce 48 b8 00 00 00 00 07 00 00 00 48 89 85 44 02 00 00 66 c7 85 54 02 00 00 00 00 48 c7 85 4c 02 00 00 00 00 00 00 48 c7 85 38 02 00 00 00 00 00 00 48 c7 85 30 02 00 00 01 00 00 00 44 89 c8 0d 00 00 00 02 89 85 40 02 00 00 4c 8d 85 30 02 00 00 48 89 d1 4c 89 f2 e8 ?? ?? ?? ?? 48 89 d7 48 85 c0 0f 84 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0xb960f6e5af62d203
        $b1 = { 4c 8d 5a 04 4d 8d 51 fc 4c 89 19 4c 89 51 08 0f b6 72 02 89 f7 83 cf 20 83 c7 9f 48 83 c7 0a 44 8d 5e d0 83 fe 3a 4c 0f 43 df 49 83 fb 0f 0f 87 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0xb3dafeca3493a404
        $b2 = { 48 8d 72 02 4d 8d 59 fe 48 89 31 4c 89 59 08 0f b6 3a 89 fb 83 cb 20 83 c3 9f 48 83 c3 0a 8d 77 d0 83 ff 3a 48 0f 43 f3 48 83 fe 0f 0f 87 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0x40523b3325ac0dac
        $b3 = { 48 8d 42 06 49 83 c1 fa 48 89 01 4c 89 49 08 0f b6 4a 04 41 89 c9 41 83 c9 20 41 83 c1 9f 49 83 c1 0a 8d 41 d0 83 f9 3a 49 0f 43 c1 48 83 f8 0f 0f 87 ?? ?? ?? ?? }
        // 12 instructions, picblockhash 0x0dc6e514c0958a44
        $b4 = { 55 41 56 56 57 53 48 81 ec b0 00 00 00 48 8d ac 24 80 00 00 00 4c 8b 49 08 4c 8b 41 20 b8 01 00 11 00 4d 29 c1 0f 82 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0x3ab3e174576f7c39
        $b5 = { 44 0f b6 00 45 89 c3 41 83 cb 20 41 83 c3 9f 49 83 c3 0a 45 8d 50 d0 41 83 f8 3a 4d 0f 43 d3 49 83 fa 10 0f 83 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_85_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.85.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.85.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 29 instructions, picblockhash 0x30527ca1110920b2
        $b0 = { 55 48 81 ec 80 00 00 00 48 8d ac 24 80 00 00 00 48 89 d0 48 8b 11 4c 8b 49 08 48 8b 49 10 48 89 55 d0 48 8d 15 ?? ?? ?? ?? 48 89 55 d8 4c 89 4d e0 4c 8d 0d ?? ?? ?? ?? 4c 89 4d e8 48 89 4d f0 48 89 55 f8 48 8d 0d ?? ?? ?? ?? 48 89 4d a0 48 c7 45 a8 04 00 00 00 48 c7 45 c0 00 00 00 00 48 8d 4d d0 48 89 4d b0 48 c7 45 b8 03 00 00 00 48 8d 55 a0 48 89 c1 41 ff d0 90 48 81 c4 80 00 00 00 5d c3 }
        // 20 instructions, picblockhash 0xa6523dcda9b66425
        $b1 = { 45 89 cb 4d 0f af da 49 c1 eb 2d 45 69 c3 10 27 00 00 44 89 cf 44 29 c7 69 df 7b 14 00 00 c1 eb 13 44 6b c3 64 44 29 c7 0f b7 ff 4c 8d 46 fc 0f b7 1c 5a 66 89 5c 35 fa 0f b7 3c 7a 66 89 7c 35 fc 4c 89 c6 41 81 f9 ff e0 f5 05 45 89 d9 77 ?? }
        // 18 instructions, picblockhash 0xc0ec2dce2baf6284
        $b2 = { 85 c0 0f 99 c2 49 8d 04 28 48 83 c0 fe 41 b9 0a 00 00 00 4d 29 c1 4c 89 4c 24 28 48 89 44 24 20 41 b8 01 00 00 00 45 31 c9 e8 ?? ?? ?? ?? 90 48 83 c4 48 5b 5f 5e 5d c3 }
        // 15 instructions, picblockhash 0x8d5010dd20c3610d
        $b3 = { 48 89 c6 4c 39 e8 4c 89 e9 48 0f 42 c8 4d 89 ee 49 29 ce 4c 01 e1 4c 39 f7 4c 0f 42 f7 48 89 da 4d 89 f0 e8 ?? ?? ?? ?? 49 8d 04 36 49 39 f5 76 ?? }
        // 15 instructions, picblockhash 0xe9011054f99ec22a
        $b4 = { 49 89 c4 4c 39 f0 4c 89 f1 48 0f 42 c8 4c 89 f3 48 29 cb 48 01 f1 49 39 df 49 0f 42 df 48 89 fa 49 89 d8 e8 ?? ?? ?? ?? 4a 8d 04 23 4d 39 e6 76 ?? }
        // 11 instructions, picblockhash 0xe2bbac2f1ac4eaf9
        $b5 = { 45 0f b7 d1 41 c1 ea 02 45 69 d2 7b 14 00 00 41 c1 ea 11 45 6b da 64 45 29 d9 45 0f b7 c9 46 0f b7 0c 4a 66 46 89 4c 05 fc 49 83 c0 fe 4d 89 d1 }
    condition:
        3 of them
}

rule rustc_std_1_86_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.86.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.86.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 34 instructions, picblockhash 0xdd397d3964b0e133
        $b0 = { 55 41 56 56 57 53 48 81 ec 80 00 00 00 48 8d ac 24 80 00 00 00 48 85 c9 48 8d 05 ?? ?? ?? ?? 48 0f 45 c1 b9 09 00 00 00 48 0f 45 ca 48 89 45 e8 48 89 4d f0 c7 45 f8 00 00 00 00 c6 45 fc 00 48 8d 45 e8 48 89 45 d8 48 8d 05 ?? ?? ?? ?? 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 02 00 00 00 48 c7 45 c8 00 00 00 00 48 8d 45 d8 48 89 45 b8 48 c7 45 c0 01 00 00 00 48 8d 4d f8 48 8d 55 a8 e8 ?? ?? ?? ?? 48 89 c6 83 e0 03 83 f8 01 75 ?? }
        // 21 instructions, picblockhash 0xa82748e5f7b446cf
        $b1 = { 55 56 57 53 48 83 ec 58 48 8d 6c 24 50 48 89 cf 4c 8b 01 49 8d 40 01 4b 8d 0c 00 48 39 c8 48 0f 47 c8 48 89 d6 48 83 f9 05 bb 04 00 00 00 48 0f 43 d9 31 c9 ba 38 00 00 00 48 89 d8 48 f7 e2 70 ?? }
        // 21 instructions, picblockhash 0xefd2475bac81e6e3
        $b2 = { 55 56 57 53 48 83 ec 58 48 8d 6c 24 50 48 89 cf 4c 8b 01 49 8d 40 01 4b 8d 0c 00 48 39 c8 48 0f 47 c8 48 89 d6 48 83 f9 05 bb 04 00 00 00 48 0f 43 d9 31 c9 ba 18 00 00 00 48 89 d8 48 f7 e2 70 ?? }
        // 21 instructions, picblockhash 0x4fa69cbd2ac97677
        $b3 = { 55 56 57 53 48 83 ec 58 48 8d 6c 24 50 48 89 cf 4c 8b 01 49 8d 40 01 4b 8d 0c 00 48 39 c8 48 0f 47 c8 48 89 d6 48 83 f9 05 bb 04 00 00 00 48 0f 43 d9 31 c9 ba 58 00 00 00 48 89 d8 48 f7 e2 70 ?? }
        // 19 instructions, picblockhash 0x61cbd22ec9ec9b0f
        $b4 = { 4c 8b 65 00 49 83 c4 f0 0f b6 70 0f 48 89 75 00 0f b7 70 0c 89 75 f8 44 0f b6 78 0e 8b 70 08 48 83 c0 10 41 c1 e7 10 44 03 7d f8 49 c1 e7 28 48 c1 e6 08 4c 09 fe 4d 89 e7 4c 8b 65 00 4c 0f ac e6 08 41 bc 05 00 00 00 e9 ?? ?? ?? ?? }
        // 19 instructions, picblockhash 0x76062b1c3c0a5aa1
        $b5 = { 55 56 57 53 48 83 ec 58 48 8d 6c 24 50 48 89 cf 48 8b 01 48 8d 48 01 4c 8d 04 00 4c 39 c1 4c 0f 47 c1 48 89 d6 49 83 f8 05 bb 04 00 00 00 49 0f 43 d8 31 c9 49 c1 e8 3c 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_87_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.87.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.87.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 27 instructions, picblockhash 0x3d3f8238eddb2070
        $b0 = { 48 8b 06 48 8d 0d ?? ?? ?? ?? 48 89 4d a8 48 8d 15 ?? ?? ?? ?? 48 89 55 b0 48 c7 45 b8 00 00 00 00 66 c7 45 c0 12 00 66 c7 45 f8 02 00 66 c7 45 08 01 00 48 c7 45 10 01 00 00 00 48 c7 45 18 00 00 00 00 c7 45 20 20 00 00 e8 48 89 4d c8 48 c7 45 d0 01 00 00 00 48 8d 4d f8 48 89 4d e8 48 c7 45 f0 01 00 00 00 48 8d 4d a8 48 89 4d d8 48 c7 45 e0 02 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 c8 e8 ?? ?? ?? ?? b3 01 84 c0 0f 85 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0x90a315cb3c995644
        $b1 = { 48 8d 4e 18 48 89 4d 28 48 8d 0d ?? ?? ?? ?? 48 89 4d 30 66 c7 45 d0 02 00 c7 45 e0 00 00 04 00 48 c7 45 f0 00 00 00 00 c7 45 f8 20 00 00 e8 48 8d 0d ?? ?? ?? ?? 48 89 4d 58 48 c7 45 60 02 00 00 00 4c 8d 65 d0 4c 89 65 78 48 c7 85 80 00 00 00 01 00 00 00 4c 8d 6d 28 4c 89 6d 68 48 c7 45 70 01 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 58 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x78bf0f610a0025ce
        $b2 = { 48 8b 06 48 8d 0d ?? ?? ?? ?? 48 89 4d 28 48 8d 15 ?? ?? ?? ?? 48 89 55 30 48 c7 45 38 00 00 00 00 66 c7 45 40 15 00 66 c7 45 d0 02 00 66 c7 45 e0 01 00 48 c7 45 e8 01 00 00 00 48 c7 45 f0 00 00 00 00 c7 45 f8 20 00 00 e8 48 89 4d 58 48 c7 45 60 01 00 00 00 48 8d 4d d0 48 89 4d 78 48 c7 85 80 00 00 00 01 00 00 00 48 8d 4d 28 48 89 4d 68 e9 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0x3794cfe6a8f21b2a
        $b3 = { 48 8b 06 48 8d 4d 2c 48 89 4d c8 4c 8d 35 ?? ?? ?? ?? 4c 89 75 d0 4c 8d 3d ?? ?? ?? ?? 4c 89 7d f8 48 c7 45 00 01 00 00 00 48 c7 45 18 00 00 00 00 4c 8d 65 c8 4c 89 65 08 48 c7 45 10 01 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 f8 e8 ?? ?? ?? ?? 84 c0 75 ?? }
        // 18 instructions, picblockhash 0x29bbd8cb4e951062
        $b4 = { 48 8b 06 48 8d 4d b8 48 89 4d 28 48 8d 0d ?? ?? ?? ?? 48 89 4d 30 48 c7 45 38 00 00 00 00 66 c7 45 40 12 00 66 c7 45 d0 02 00 66 c7 45 e0 01 00 48 c7 45 e8 01 00 00 00 48 c7 45 f0 00 00 00 00 c7 45 f8 20 00 00 e8 48 8d 0d ?? ?? ?? ?? 48 89 4d 58 48 c7 45 60 02 00 00 00 4c 89 65 78 48 c7 85 80 00 00 00 01 00 00 00 4c 89 6d 68 }
        // 17 instructions, picblockhash 0xd3dce0e539796559
        $b5 = { 8b 85 90 00 00 00 89 45 a8 48 8b 06 48 8d 4d a8 48 89 4d c8 4c 89 75 d0 4c 89 7d f8 48 c7 45 00 01 00 00 00 48 c7 45 18 00 00 00 00 4c 89 65 08 48 c7 45 10 01 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 f8 e8 ?? ?? ?? ?? 84 c0 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_88_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.88.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.88.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 45 instructions, picblockhash 0x29d1adaf86c42a76
        $b0 = { 55 48 89 e5 89 c8 c1 e0 0b 31 d2 81 f9 2f 18 01 00 41 b9 11 00 00 00 4c 0f 42 ca 4d 8d 51 08 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 20 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 04 47 8b 5c 90 10 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 02 47 8b 5c 88 08 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 ef 02 00 00 49 83 fa 20 77 ?? }
        // 45 instructions, picblockhash 0x37b06391fdd0d879
        $b1 = { 55 48 89 e5 89 c8 c1 e0 0b 31 d2 81 f9 30 1c 01 00 41 b9 12 00 00 00 4c 0f 42 ca 4d 8d 51 09 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 24 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 05 47 8b 5c 90 14 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 02 47 8b 5c 88 08 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 89 03 00 00 49 83 fa 23 77 ?? }
        // 40 instructions, picblockhash 0x1361551509ffc7e3
        $b2 = { 55 48 89 e5 89 c8 c1 e0 0b 31 d2 81 f9 80 07 01 00 41 b9 0b 00 00 00 4c 0f 42 ca 4d 8d 51 05 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 14 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 03 47 8b 5c 90 0c 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 01 47 8b 5c 88 04 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 47 8b 1c 88 41 c1 e3 0b 45 31 d2 41 39 c3 41 0f 94 c2 4d 11 ca 43 8b 04 90 c1 e8 15 41 b9 3f 01 00 00 49 83 fa 14 77 ?? }
        // 20 instructions, picblockhash 0x9bca14c70f66b37e
        $b3 = { 0f 10 01 0f 10 49 10 0f 11 4a 10 0f 11 02 41 0f 10 00 41 0f 10 48 10 0f 11 4a 30 0f 11 42 20 0f 10 00 0f 10 48 10 0f 11 42 40 0f 11 4a 50 41 0f 10 01 41 0f 10 49 10 0f 11 42 60 0f 11 4a 70 5b 5e 5d c3 }
        // 9 instructions, picblockhash 0xecdc9a46d348f63c
        $b4 = { 55 56 57 48 83 ec 10 48 8d 6c 24 10 48 89 d0 48 d1 e8 48 01 d0 75 ?? }
        // 9 instructions, picblockhash 0xcc6ceae77e629f54
        $b5 = { 55 56 53 48 89 e5 48 8b 41 10 4c 8b 41 30 41 b1 01 49 39 c0 72 ?? }
    condition:
        3 of them
}

rule rustc_std_1_91_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.91.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.91.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 43 instructions, picblockhash 0x39344a96455c0c58
        $b0 = { 89 c8 c1 e0 0b 31 d2 81 f9 40 6d 01 00 41 b9 1a 00 00 00 4c 0f 42 ca 4d 8d 51 0d 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 34 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 07 47 8b 5c 90 1c 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 03 47 8b 5c 88 0c 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 02 47 8b 5c 90 08 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 e7 05 00 00 49 83 fa 33 77 ?? }
        // 43 instructions, picblockhash 0x7dfae2d724473cd8
        $b1 = { 89 c8 c1 e0 0b 31 d2 81 f9 50 14 01 00 41 b9 15 00 00 00 4c 0f 42 ca 4d 8d 51 0a 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 28 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 05 47 8b 5c 90 14 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 03 47 8b 5c 88 0c 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 1f 01 00 00 49 83 fa 28 77 ?? }
        // 43 instructions, picblockhash 0xab59b541f99eb35c
        $b2 = { 89 c8 c1 e0 0b 31 d2 81 f9 30 1c 01 00 41 b9 12 00 00 00 4c 0f 42 ca 4d 8d 51 09 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 24 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 05 47 8b 5c 90 14 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 02 47 8b 5c 88 08 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 7f 03 00 00 49 83 fa 23 77 ?? }
        // 38 instructions, picblockhash 0xf131f9a8493b6876
        $b3 = { 89 c8 c1 e0 0b 31 d2 81 f9 80 07 01 00 41 b9 0b 00 00 00 4c 0f 42 ca 4d 8d 51 05 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 14 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 03 47 8b 5c 90 0c 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 01 47 8b 5c 88 04 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 47 8b 1c 88 41 c1 e3 0b 45 31 d2 41 39 c3 41 0f 94 c2 4d 11 ca 43 8b 04 90 c1 e8 15 41 b9 3b 01 00 00 49 83 fa 14 77 ?? }
        // 32 instructions, picblockhash 0xb3c6ac8a1d13a129
        $b4 = { 55 48 81 ec 90 00 00 00 48 8d ac 24 80 00 00 00 48 8b 01 48 8b 0a 48 8b 52 08 0f 10 00 0f 11 45 d0 4c 8d 40 10 48 83 c0 14 4c 8d 4d d0 4c 89 4d e0 4c 8d 0d ?? ?? ?? ?? 4c 89 4d e8 4c 89 45 f0 4c 8d 05 ?? ?? ?? ?? 4c 89 45 f8 48 89 45 00 4c 89 45 08 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 03 00 00 00 48 8d 45 e0 48 89 45 b0 48 c7 45 b8 03 00 00 00 48 c7 45 c0 00 00 00 00 4c 8d 45 a0 e8 ?? ?? ?? ?? 90 48 81 c4 90 00 00 00 5d c3 }
        // 27 instructions, picblockhash 0x33d75c3df4ef7330
        $b5 = { 48 8b 4e 28 48 8b 11 31 c9 48 83 f8 01 0f 95 c1 4c 8d 05 ?? ?? ?? ?? 4c 0f 44 c0 4c 89 45 38 48 89 4d 40 48 89 5d 18 48 8d 05 ?? ?? ?? ?? 48 89 45 20 48 8d 45 38 48 89 45 28 48 8d 05 ?? ?? ?? ?? 48 89 45 30 48 8b 0a 48 8b 52 08 48 8d 05 ?? ?? ?? ?? 48 89 45 c8 48 c7 45 d0 03 00 00 00 48 8d 45 18 48 89 45 d8 48 c7 45 e0 02 00 00 00 48 c7 45 e8 00 00 00 00 4c 8d 45 c8 e8 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_92_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.92.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.92.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 24 instructions, picblockhash 0x96c6162c5a5809ac
        $b0 = { 55 56 57 48 83 ec 30 48 8d 6c 24 30 48 89 cf 8b 71 08 ba 01 00 00 00 89 f1 e8 ?? ?? ?? ?? 48 89 7d f8 48 8d 4d f8 e8 ?? ?? ?? ?? 89 f1 31 d2 e8 ?? ?? ?? ?? 48 8b 05 ?? ?? ?? ?? 0f b6 00 48 8b 05 ?? ?? ?? ?? 48 83 c4 30 5f 5e 5d c3 }
        // 21 instructions, picblockhash 0x18b4d923c7b28a82
        $b1 = { 48 8b 03 48 8d 0d ?? ?? ?? ?? 48 89 4d 10 48 8d 15 ?? ?? ?? ?? 48 89 55 18 48 c7 45 20 00 00 00 00 66 c7 45 28 12 00 48 89 4d c0 48 c7 45 c8 01 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 4d e0 48 c7 45 e8 01 00 00 00 48 8d 4d 10 48 89 4d d0 48 c7 45 d8 02 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 c0 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 21 instructions, picblockhash 0xa5db50bfa0bbd6e8
        $b2 = { 41 0f 10 47 40 0f 29 45 00 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 41 0f 10 5f 30 0f 29 5d f0 0f 29 55 e0 0f 29 4d d0 0f 29 45 c0 48 8b 03 48 8d 4d c0 48 89 4d b0 48 8d 0d ?? ?? ?? ?? 48 89 4d b8 48 8d 0d ?? ?? ?? ?? 48 89 4d 10 48 c7 45 18 01 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 4d 30 48 c7 45 38 01 00 00 00 }
        // 20 instructions, picblockhash 0xf8cd85bff8f2db8b
        $b3 = { 41 0f 10 47 40 0f 29 45 00 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 41 0f 10 5f 30 0f 29 5d f0 0f 29 55 e0 0f 29 4d d0 0f 29 45 c0 48 8b 03 48 8d 4d c0 48 89 4d b0 48 8d 0d ?? ?? ?? ?? 48 89 4d b8 48 8d 0d ?? ?? ?? ?? 48 89 4d 10 48 c7 45 18 01 00 00 00 48 c7 45 30 00 00 00 00 eb ?? }
        // 19 instructions, picblockhash 0xa05cf8caa41c30a7
        $b4 = { 48 8d 4b 18 48 89 4d 10 48 8d 0d ?? ?? ?? ?? 48 89 4d 18 48 8d 0d ?? ?? ?? ?? 48 89 4d c0 48 c7 45 c8 02 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 4d e0 48 c7 45 e8 01 00 00 00 4c 8d 65 10 4c 89 65 d0 48 c7 45 d8 01 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 c0 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0x1b4dafa75dccd99f
        $b5 = { 48 8b 03 48 8d 4d ac 48 89 4d 10 4c 8d 35 ?? ?? ?? ?? 4c 89 75 18 4c 8d 3d ?? ?? ?? ?? 4c 89 7d c0 48 c7 45 c8 01 00 00 00 48 c7 45 e0 00 00 00 00 4c 8d 65 10 4c 89 65 d0 48 c7 45 d8 01 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 c0 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_93_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.93.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.93.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 16 instructions, picblockhash 0xbad12066ca2ac908
        $b0 = { 55 48 83 ec 50 48 8d 6c 24 50 48 89 4d f8 48 89 55 f0 48 8d 45 f8 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 8d 4d f0 48 89 4d e0 48 89 45 e8 48 8d 0d ?? ?? ?? ?? 48 8d 55 d0 e8 ?? ?? ?? ?? cc }
        // 11 instructions, picblockhash 0x6c7b7ffb32a228bd
        $b1 = { 45 31 c9 4c 39 ea 41 0f 95 c1 49 01 d1 31 c0 4d 39 e9 0f 95 c0 4c 01 c8 41 b9 03 00 00 00 41 80 fa f0 0f 82 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0x9adf09d74c264114
        $b2 = { 41 0f b6 02 83 e2 1f c1 e2 06 83 e0 3f 01 d0 05 00 d8 00 00 66 89 45 06 4d 89 e1 49 29 c9 0f 82 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x1fd7ef5d0eaf1eda
        $b3 = { 48 89 4d 28 48 89 45 30 45 31 db 48 39 d0 41 0f 92 c3 48 8d 05 ?? ?? ?? ?? 41 ba 01 00 00 00 4c 0f 42 d0 4f 8d 1c 9b }
        // 7 instructions, picblockhash 0xc428c7746568e347
        $b4 = { 4d 01 cc 31 d2 4c 39 e8 0f 95 c2 48 01 c2 4c 39 e8 0f 84 ?? ?? ?? ?? }
        // 7 instructions, picblockhash 0x6dedcefca49495ca
        $b5 = { 48 8d 75 a0 48 8d 55 fc 48 89 f1 e8 ?? ?? ?? ?? 80 3e 00 b8 00 00 11 00 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_94_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.94.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.94.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 26 instructions, picblockhash 0xe1251ef3b0e1ca41
        $b0 = { 8b 45 0b 48 8b 4d 00 89 41 4b 8b 45 08 89 41 48 48 89 11 48 8b 45 d8 48 89 41 08 48 8b 45 d0 48 89 41 10 48 8b 45 e8 48 89 41 18 48 8b 45 c8 48 89 41 20 48 8b 45 c0 48 89 41 28 48 8b 45 10 48 89 41 30 48 8b 45 18 48 89 41 38 48 8b 45 20 48 89 41 40 48 8b 45 f0 48 89 41 4f 48 8b 45 f8 88 41 57 }
        // 15 instructions, picblockhash 0x0e2994418460ec62
        $b1 = { 4d 8b 54 11 f8 4d 89 d3 4d 31 f3 48 89 f3 4c 29 db 4c 09 d3 4d 8b 14 11 4d 31 f2 49 89 f3 4d 29 d3 4d 09 d3 4c 21 fb 4c 21 db 4c 39 fb 75 ?? }
        // 14 instructions, picblockhash 0x55f3c62015c7d89e
        $b2 = { 4c 8d 7d b4 41 b8 50 02 00 00 4c 89 f9 31 d2 e8 ?? ?? ?? ?? c7 44 24 28 00 00 00 00 48 c7 44 24 20 00 00 00 00 4c 89 f1 ba 01 00 00 00 4d 89 f8 45 31 c9 e8 ?? ?? ?? ?? 48 83 f8 ff 0f 84 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0xc87ac7773dc7f0a2
        $b3 = { 4c 89 c0 31 d2 48 f7 b5 c8 01 00 00 49 89 c0 31 d2 49 f7 f2 49 89 c1 4d 01 c1 49 81 f9 c8 01 00 00 72 ?? }
        // 9 instructions, picblockhash 0xa6a9f33108c174f1
        $b4 = { 48 89 4d 28 4c 89 45 30 45 31 db 49 39 d0 41 0f 92 c3 4c 8d 05 ?? ?? ?? ?? 41 ba 01 00 00 00 4d 0f 42 d0 4f 8d 1c 9b }
        // 7 instructions, picblockhash 0x279ec67a09542b89
        $b5 = { 49 89 f4 4c 89 f6 4d 89 fe 45 31 ed 48 89 df 49 89 df eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_95_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.95.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.95.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 23 instructions, picblockhash 0xf8137b46cbe3bbb9
        $b0 = { 89 45 3c 48 8d 45 c8 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 8d 45 3c 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 00 48 8d 45 a8 48 89 45 08 48 8d 05 ?? ?? ?? ?? 48 89 45 10 48 8d 45 d0 48 89 45 18 48 8d 05 ?? ?? ?? ?? 48 89 45 20 48 8d 4d b8 48 89 4d 28 48 89 45 30 48 8d 0d ?? ?? ?? ?? 48 8d 55 e8 e8 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0x6887ac25a466d1e3
        $b1 = { 89 55 3c 48 8d 45 e0 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 8d 45 3c 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 00 48 8d 45 a8 48 89 45 08 48 8d 05 ?? ?? ?? ?? 48 89 45 10 48 8d 45 d0 48 89 45 18 48 8d 05 ?? ?? ?? ?? 48 89 45 20 48 8d 4d b8 48 89 4d 28 48 89 45 30 48 8d 0d ?? ?? ?? ?? 48 8d 55 e8 e8 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0x560ae63290a97c08
        $b2 = { 48 8d 45 c8 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 8d 4d e0 48 89 4d f8 48 89 45 00 48 8d 45 d0 48 89 45 08 48 8d 05 ?? ?? ?? ?? 48 89 45 10 48 8d 4d b8 48 89 4d 18 48 89 45 20 48 8d 0d ?? ?? ?? ?? 48 8d 55 e8 e8 ?? ?? ?? ?? cc }
        // 14 instructions, picblockhash 0x90e9fd720a6c1ac3
        $b3 = { 48 8d 45 c8 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 8d 45 d0 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 00 48 8d 4d b8 48 89 4d 08 48 89 45 10 48 8d 0d ?? ?? ?? ?? 48 8d 55 e8 e8 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0x2e8083dea8b30fcd
        $b4 = { 48 8d 45 e0 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 8d 45 d0 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 00 48 8d 4d b8 48 89 4d 08 48 89 45 10 48 8d 0d ?? ?? ?? ?? 48 8d 55 e8 e8 ?? ?? ?? ?? }
        // 12 instructions, picblockhash 0xf18592fa4b62f1f4
        $b5 = { 4c 8d 0d ?? ?? ?? ?? 31 c9 48 89 fa e8 ?? ?? ?? ?? 48 89 c3 48 89 f1 48 89 fa e8 ?? ?? ?? ?? 48 89 d9 e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? cc }
    condition:
        3 of them
}

rule rustc_std_1_97_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.97.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.97.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 21 instructions, picblockhash 0x64cdff870d38ac67
        $b0 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec c8 00 00 00 48 8d ac 24 80 00 00 00 0f 10 01 0f 10 49 10 0f 10 51 20 0f 10 59 30 0f 29 5d 30 0f 29 55 20 0f 29 4d 10 0f 29 45 00 0f b6 45 38 3c 02 0f 85 ?? ?? ?? ?? }
        // 16 instructions, picblockhash 0xdad5af26d61bc421
        $b1 = { 55 41 57 41 56 56 57 53 48 83 ec 38 48 8d 6c 24 30 c7 45 00 00 00 00 00 c6 45 04 00 be 3c 00 00 00 48 8d 3d ?? ?? ?? ?? 48 8d 5d f8 49 89 ee 4c 8d 3d ?? ?? ?? ?? eb ?? }
        // 16 instructions, picblockhash 0x838407ed13fe2f70
        $b2 = { 55 41 57 41 56 56 57 53 48 83 ec 38 48 8d 6c 24 30 c7 45 00 00 00 00 00 c6 45 04 00 be 44 00 00 00 48 8d 3d ?? ?? ?? ?? 48 8d 5d f8 49 89 ee 4c 8d 3d ?? ?? ?? ?? eb ?? }
        // 15 instructions, picblockhash 0x1dcedabaa2e89f8d
        $b3 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 88 00 00 00 48 8d ac 24 80 00 00 00 48 89 d7 48 89 ce 0f b6 52 38 80 fa 03 75 ?? }
        // 13 instructions, picblockhash 0x543c2b4fafa34635
        $b4 = { c6 47 39 03 48 8b 07 48 8b 4f 30 48 89 4e 20 0f 10 47 21 0f 11 46 11 0f 10 47 11 0f 11 46 01 0f b6 4d 07 88 0e 48 89 46 28 48 89 5e 30 e9 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0x054fbf7479358b68
        $b5 = { 44 0f b6 67 03 48 83 c7 04 83 e0 07 c1 e0 12 c1 e1 06 41 83 e4 3f 41 09 cc 41 09 c4 41 83 fc 27 76 ?? }
    condition:
        3 of them
}

rule rustc_std_1_98_1_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.98.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.98.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
    strings:
        // 43 instructions, picblockhash 0x4fec87212aa081a7
        $b0 = { 89 c8 c1 e0 0b 31 d2 81 f9 fc b2 01 00 41 b9 1b 00 00 00 4c 0f 42 ca 4d 8d 51 0d 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 34 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 07 47 8b 5c 90 1c 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 03 47 8b 5c 88 0c 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 02 47 8b 5c 90 08 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 b5 05 00 00 49 83 fa 34 77 ?? }
        // 34 instructions, picblockhash 0xb1cfbb37fce0b85b
        $b1 = { 89 c8 c1 e0 0b 31 d2 81 f9 bd 10 01 00 0f 93 c2 4c 8d 0c 92 48 8d 14 92 48 83 c2 03 4c 8d 05 ?? ?? ?? ?? 47 8b 54 88 0c 41 c1 e2 0b 41 39 c2 49 0f 47 d1 4c 8d 4a 01 45 8b 54 90 04 41 c1 e2 0b 41 39 c2 4c 0f 47 ca 49 8d 51 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 49 0f 47 d1 45 8b 14 90 41 c1 e2 0b 45 31 c9 41 39 c2 41 0f 94 c1 49 11 d1 43 8b 04 88 c1 e8 15 ba 2b 00 00 00 49 83 f9 09 77 ?? }
        // 33 instructions, picblockhash 0xd87403c8f6cf4a9b
        $b2 = { 89 c8 c1 e0 0b 31 d2 81 f9 00 fe 00 00 41 b9 06 00 00 00 4c 0f 42 ca 4d 8d 51 03 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 0c 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 23 00 00 00 49 83 fa 0a 77 ?? }
        // 26 instructions, picblockhash 0x0ebcf96c2e648b09
        $b3 = { 48 89 d7 41 0f b6 01 88 45 07 4c 8b 22 44 0f b6 5a 10 31 c0 41 83 fb 03 14 ff 4c 8b 72 08 0c 07 48 89 45 e0 0f b6 42 3a 88 45 05 48 8b 42 30 48 8d 48 01 48 85 c0 48 0f 44 c8 4c 8b 52 20 49 8d 1c 0a 48 83 c3 02 4d 8d 2c 0a 49 83 c5 08 49 83 c2 04 4d 89 f7 44 88 45 06 eb ?? }
        // 25 instructions, picblockhash 0x5e5a332d467c4e0c
        $b4 = { 55 56 57 48 83 ec 20 48 8d 6c 24 20 48 89 ce 8b 79 04 ba 01 00 00 00 89 f9 e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 89 c1 31 d2 49 89 f0 e8 ?? ?? ?? ?? 89 f9 31 d2 e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? 90 48 83 c4 20 5f 5e 5d c3 }
        // 25 instructions, picblockhash 0x0953f3bb5f2f1c0f
        $b5 = { 55 56 57 48 83 ec 20 48 8d 6c 24 20 48 89 ce 8b 79 10 ba 01 00 00 00 89 f9 e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 89 c1 31 d2 49 89 f0 e8 ?? ?? ?? ?? 89 f9 31 d2 e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? 90 48 83 c4 20 5f 5e 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_99_0_x86_64_pc_windows_gnu
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.99.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-gnu"
        rustc_version = "1.99.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "2026-10-13, sweep 1.39.0-1.99.0 (1.46.0 missing): 0 of 4000 non-Rust; 5 Malpedia samples, 4 correct, 0 wrong; no QA targets"
        provisional = "true"
        provisional_reason = "newest version in the sweep: no newer release to test uniqueness against"
    strings:
        // 45 instructions, picblockhash 0xb7db2e6e2a16000e
        $b0 = { 56 89 c8 c1 e0 0b 31 d2 81 f9 f3 1e 01 00 41 ba 12 00 00 00 4c 0f 42 d2 4d 8d 5a 09 4c 8d 0d ?? ?? ?? ?? 41 b8 ff ff 1f 00 43 8b 74 91 24 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 04 43 8b 74 99 10 44 21 c6 39 f1 4d 0f 42 d3 4d 8d 5a 02 43 8b 74 91 08 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 01 43 8b 74 99 04 44 21 c6 39 f1 4d 0f 42 d3 49 8d 72 01 47 8b 5c 91 04 45 21 c3 44 39 d9 49 0f 42 f2 45 8b 14 b1 41 c1 e2 0b 45 31 db 41 39 c2 41 0f 94 c3 49 11 f3 43 8b 04 99 c1 e8 15 41 ba 97 03 00 00 49 83 fb 22 77 ?? }
        // 45 instructions, picblockhash 0x3252a5a49886b0a0
        $b1 = { 56 89 c8 c1 e0 0b 31 d2 81 f9 fc b2 01 00 41 ba 1b 00 00 00 4c 0f 42 d2 4d 8d 5a 0d 4c 8d 0d ?? ?? ?? ?? 41 b8 ff ff 1f 00 43 8b 74 91 34 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 07 43 8b 74 99 1c 44 21 c6 39 f1 4d 0f 42 d3 4d 8d 5a 03 43 8b 74 91 0c 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 02 43 8b 74 99 08 44 21 c6 39 f1 4d 0f 42 d3 49 8d 72 01 47 8b 5c 91 04 45 21 c3 44 39 d9 49 0f 42 f2 45 8b 14 b1 41 c1 e2 0b 45 31 db 41 39 c2 41 0f 94 c3 49 11 f3 43 8b 04 99 c1 e8 15 41 ba b5 05 00 00 49 83 fb 34 77 ?? }
        // 44 instructions, picblockhash 0xc9789f163ddb33be
        $b2 = { 45 31 c9 81 f9 ab 0e 01 00 41 0f 93 c1 89 c8 c1 e0 0b 41 c1 e1 04 4d 8d 51 08 4c 8d 05 ?? ?? ?? ?? ba ff ff 1f 00 47 8b 5c 88 20 41 21 d3 44 39 d9 4d 0f 42 d1 4d 8d 4a 04 47 8b 5c 90 10 41 21 d3 44 39 d9 4d 0f 42 ca 4d 8d 51 02 47 8b 5c 88 08 41 21 d3 44 39 d9 4d 0f 42 d1 4d 8d 4a 01 47 8b 5c 90 04 41 21 d3 44 39 d9 4d 0f 42 ca 4d 8d 59 01 47 8b 54 88 04 41 21 d2 44 39 d1 4d 0f 42 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 ff 02 00 00 49 83 fa 1f 77 ?? }
        // 35 instructions, picblockhash 0x83de0ef5817e2e0a
        $b3 = { 48 89 cb 4d 89 ce 4c 8b 09 48 83 c1 18 4d 3b 0e 4d 8d 4e 18 4d 0f 42 ce 4c 0f 42 f3 4d 8b 7e 10 4d 89 7a 10 48 0f 43 cb 49 8b 18 4c 8b 3a 4c 39 fb 41 bc 00 00 00 00 49 83 d4 ff 4c 39 fb 4c 89 c3 48 0f 42 da 41 0f 10 06 41 be 00 00 00 00 4d 19 f6 41 0f 11 02 49 83 c2 18 4c 8b 7b 10 4d 89 7b 10 0f 10 03 41 0f 11 03 4b 8d 1c 64 4d 8d 04 d8 4b 8d 1c 76 48 8d 14 da 49 83 c3 e8 48 ff c8 0f 85 ?? ?? ?? ?? }
        // 35 instructions, picblockhash 0x46137a200ecf9a12
        $b4 = { 56 89 c8 c1 e0 0b 31 d2 81 f9 00 fe 00 00 41 ba 06 00 00 00 4c 0f 42 d2 4d 8d 5a 03 4c 8d 0d ?? ?? ?? ?? 41 b8 ff ff 1f 00 43 8b 74 91 0c 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 01 43 8b 74 99 04 44 21 c6 39 f1 4d 0f 42 d3 49 8d 72 01 47 8b 5c 91 04 45 21 c3 44 39 d9 49 0f 42 f2 45 8b 14 b1 41 c1 e2 0b 45 31 db 41 39 c2 41 0f 94 c3 49 11 f3 43 8b 04 99 c1 e8 15 41 ba 23 00 00 00 49 83 fb 0a 77 ?? }
        // 35 instructions, picblockhash 0x020b28c7e843d8f8
        $b5 = { 89 c8 c1 e0 0b 31 d2 81 f9 bd 10 01 00 0f 93 c2 4c 8d 04 92 4c 8d 14 92 49 83 c2 03 4c 8d 0d ?? ?? ?? ?? ba ff ff 1f 00 47 8b 5c 81 0c 41 21 d3 44 39 d9 4d 0f 42 d0 4d 8d 42 01 47 8b 5c 91 04 41 21 d3 44 39 d9 4d 0f 42 c2 4d 8d 58 01 47 8b 54 81 04 41 21 d2 44 39 d1 4d 0f 42 d8 47 8b 04 99 41 c1 e0 0b 45 31 d2 41 39 c0 41 0f 94 c2 4d 11 da 43 8b 04 91 c1 e8 15 41 b8 2b 00 00 00 49 83 fa 09 77 ?? }
    condition:
        3 of them
}
