rule rustc_std_1_39_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.39.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.39.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 32 instructions, picblockhash 0x3862f00856262730
        $b0 = { 48 8b 84 24 90 01 00 00 48 89 84 24 38 02 00 00 48 8d 8c 24 40 02 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 38 02 00 00 ba 01 00 00 00 e8 ?? ?? ?? ?? 48 8b 84 24 90 01 00 00 48 89 84 24 e0 02 00 00 48 8d 8c 24 e8 02 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 e0 02 00 00 ba 02 00 00 00 e8 ?? ?? ?? ?? 48 8b 84 24 90 01 00 00 48 89 84 24 e0 00 00 00 48 8d 8c 24 e8 00 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 e0 00 00 00 ba 03 00 00 00 e8 ?? ?? ?? ?? 4c 8b 54 24 38 4c 8d 44 24 50 45 31 c9 49 83 fa 29 72 ?? }
        // 23 instructions, picblockhash 0x4f0a3824d44f8a16
        $b1 = { 41 8b 2f 41 8b 77 04 48 8d 6c ad 00 48 01 dd 41 89 2f 48 c1 ed 20 48 8d 1c b6 48 01 eb 41 89 5f 04 48 c1 eb 20 41 8b 6f 08 48 8d 6c ad 00 48 01 dd 41 89 6f 08 48 c1 ed 20 41 8b 5f 0c 48 8d 1c 9b 48 01 eb 41 89 5f 0c 48 c1 eb 20 49 83 c7 10 48 83 c2 fc 75 ?? }
        // 23 instructions, picblockhash 0xd7c86f9c78d9a5e9
        $b2 = { 8b 4f fc 48 c1 e0 20 48 09 c8 48 c1 e8 09 48 f7 e3 8b 47 f8 48 c1 ea 0b 69 ea 00 ca 9a 3b 29 e9 89 57 fc 48 c1 e1 20 48 09 c1 48 89 c8 48 c1 e8 09 48 f7 e3 48 c1 ea 0b 48 69 c2 00 ca 9a 3b 48 29 c1 89 57 f8 48 83 c7 f8 48 89 c8 48 83 c6 fe 75 ?? }
        // 23 instructions, picblockhash 0xf1ffa47d47f9a772
        $b3 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 48 49 89 d7 8a 5a 39 31 c0 84 db 0f 95 c0 45 31 f6 80 fb 01 48 8d 44 00 ff 49 0f 44 c6 49 89 cc 48 83 c0 01 41 b8 00 00 00 00 48 83 f8 01 77 ?? }
        // 23 instructions, picblockhash 0x13c7d58bc0511dfc
        $b4 = { 8b 11 8b 69 04 48 8d 14 92 48 8d 14 53 89 11 48 c1 ea 20 48 8d 6c ad 00 48 8d 14 6a 89 51 04 48 c1 ea 20 8b 69 08 48 8d 6c ad 00 48 8d 14 6a 89 51 08 48 c1 ea 20 8b 69 0c 48 8d 6c ad 00 48 8d 1c 6a 89 59 0c 48 c1 eb 20 48 83 c1 10 48 83 c0 fc 75 ?? }
        // 22 instructions, picblockhash 0x45a487199573fc02
        $b5 = { 41 57 41 56 56 57 53 48 83 ec 20 89 d0 83 e0 07 41 be 08 00 00 00 49 29 c6 48 85 c0 4c 0f 44 f0 4c 89 c0 4c 29 f0 83 e0 0f 45 31 db 4d 39 f0 4d 0f 42 f0 4c 0f 43 d8 4d 89 c2 4d 29 da 0f 82 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_41_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.41.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.41.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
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

rule rustc_std_1_43_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.43.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.43.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 26 instructions, picblockhash 0x38de0f2accd4b917
        $b0 = { 48 89 54 24 10 55 41 57 41 56 41 55 41 54 56 57 53 48 83 ec 28 48 8d 6a 50 48 8b 45 f0 48 89 45 e0 48 8d 4d d0 e8 ?? ?? ?? ?? 90 48 83 c4 28 5b 5f 5e 41 5c 41 5d 41 5e 41 5f 5d c3 }
        // 21 instructions, picblockhash 0x5ae72bdec17a6c61
        $b1 = { 48 89 9d 00 04 00 00 48 89 85 08 04 00 00 48 8d 85 c0 03 00 00 48 89 85 d8 03 00 00 48 8d 05 ?? ?? ?? ?? 48 89 85 e0 03 00 00 48 8d 85 00 04 00 00 48 89 85 e8 03 00 00 48 8d 05 ?? ?? ?? ?? 48 89 85 f0 03 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 02 00 00 00 48 c7 45 b8 00 00 00 00 48 8d 85 d8 03 00 00 48 89 45 c8 48 c7 45 d0 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d a8 e8 ?? ?? ?? ?? eb ?? }
        // 20 instructions, picblockhash 0x635a8ceb96b9077d
        $b2 = { 41 83 e6 1f 41 c1 e6 06 41 83 e7 3f 43 8d 04 3e 05 00 d8 00 00 48 83 c6 fd 05 00 24 00 00 0f b7 d0 09 ea 81 c2 00 00 01 00 48 89 d9 e8 ?? ?? ?? ?? 4c 8b 43 10 c6 44 24 20 01 48 8d 4c 24 28 48 89 da 49 89 f1 e8 ?? ?? ?? ?? 48 83 7c 24 28 01 74 ?? }
        // 19 instructions, picblockhash 0x9bf4a1ce985bea2e
        $b3 = { 4d 89 17 49 89 4f 08 4d 89 4f 10 4d 89 6f 18 0f 10 44 24 28 0f 10 4c 24 38 41 0f 11 47 20 41 0f 11 4f 30 48 8b 44 24 48 49 89 47 40 48 83 c4 50 5b 5f 5e 41 5c 41 5d 41 5e 41 5f c3 }
        // 17 instructions, picblockhash 0x0f6a9e506d654e17
        $b4 = { c1 e8 12 0c f0 88 44 24 34 89 d0 c1 e8 0c 24 3f 0c 80 88 44 24 35 89 d0 c1 e8 06 24 3f 0c 80 88 44 24 36 80 e2 3f 80 ca 80 88 54 24 37 bb 04 00 00 00 }
        // 17 instructions, picblockhash 0xb6b72e25c4563aa5
        $b5 = { c1 e8 12 0c f0 88 44 24 34 89 f8 c1 e8 0c 24 3f 0c 80 88 44 24 35 89 f8 c1 e8 06 24 3f 0c 80 88 44 24 36 40 80 e7 3f 40 80 cf 80 40 88 7c 24 37 bf 04 00 00 00 }
    condition:
        3 of them
}

rule rustc_std_1_44_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.44.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.44.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 30 instructions, picblockhash 0x36a0574d71ec44e9
        $b0 = { 48 8b 84 24 90 01 00 00 48 89 84 24 38 02 00 00 48 8d 8c 24 40 02 00 00 41 b8 a0 00 00 00 4c 89 d6 4c 89 d2 e8 ?? ?? ?? ?? 48 8d 8c 24 38 02 00 00 ba 01 00 00 00 e8 ?? ?? ?? ?? 48 8b 84 24 90 01 00 00 48 89 84 24 e0 02 00 00 48 8d 8c 24 e8 02 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 e0 02 00 00 ba 02 00 00 00 e8 ?? ?? ?? ?? 48 8b 84 24 90 01 00 00 48 89 84 24 e0 00 00 00 48 8d 8c 24 e8 00 00 00 41 b8 a0 00 00 00 48 89 f2 e8 ?? ?? ?? ?? 48 8d 8c 24 e0 00 00 00 ba 03 00 00 00 e8 ?? ?? ?? ?? 45 31 c0 48 8b 74 24 38 }
        // 23 instructions, picblockhash 0xf63b2959a930ee22
        $b1 = { 8b 38 8b 70 04 48 8d 3c bf 48 8d 6c 7d 00 89 28 48 c1 ed 20 48 8d 3c b6 48 8d 6c 7d 00 89 68 04 48 c1 ed 20 8b 78 08 48 8d 3c bf 48 8d 6c 7d 00 89 68 08 48 c1 ed 20 8b 78 0c 48 8d 3c bf 48 8d 6c 7d 00 89 68 0c 48 c1 ed 20 48 83 c0 10 48 83 c2 fc 75 ?? }
        // 18 instructions, picblockhash 0x29c65ae86a2ad223
        $b2 = { 56 48 83 ec 50 48 89 ce 48 8b 02 4c 8b 4a 08 41 0f 10 00 41 0f 10 48 10 41 0f 10 50 20 0f 29 54 24 40 0f 29 4c 24 30 0f 29 44 24 20 4c 8d 44 24 20 48 89 c2 41 ff 51 40 48 89 f0 48 83 c4 50 5e c3 }
        // 18 instructions, picblockhash 0x9143dfd6728aa4ba
        $b3 = { 48 c1 ea 32 80 ca f0 88 55 fc 48 89 c2 48 c1 ea 2c 80 e2 3f 80 ca 80 88 55 fd 48 c1 e8 26 24 3f 0c 80 88 45 fe 80 e1 3f 80 c9 80 88 4d ff bb 04 00 00 00 66 2e 0f 1f 84 00 00 00 00 00 0f 1f 44 00 00 }
        // 14 instructions, picblockhash 0x4e4743092ea288d0
        $b4 = { 4c 8b 84 24 30 01 00 00 48 89 8c 24 b8 00 00 00 4c 89 9c 24 c0 00 00 00 48 8d 3d ?? ?? ?? ?? 48 8d 35 ?? ?? ?? ?? 45 84 d2 48 0f 45 f7 41 80 f2 01 41 0f b6 fa 48 8d 3c bf 48 89 b4 24 c8 00 00 00 48 89 bc 24 d0 00 00 00 48 39 d0 0f 87 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0xcde8ac941c5df469
        $b5 = { 4c 01 f6 48 89 f9 4c 89 f2 49 89 f0 48 83 c4 28 5b 5d 5f 5e 41 5c 41 5d 41 5e 41 5f e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_47_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.47.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.47.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 35 instructions, picblockhash 0xf878a6504e98e103
        $b0 = { 56 57 53 48 83 ec 40 48 89 d6 48 89 cf 48 8d 59 08 48 8b 4a 20 48 8b 42 28 48 8d 15 ?? ?? ?? ?? 41 b8 09 00 00 00 ff 50 18 48 89 74 24 28 88 44 24 30 c6 44 24 31 00 48 89 7c 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 74 24 28 4c 8d 4c 24 38 41 b8 0b 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 48 89 5c 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 4c 8d 4c 24 38 41 b8 09 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 80 7c 24 31 00 8a 44 24 30 74 ?? }
        // 24 instructions, picblockhash 0x70eafac30a37b884
        $b1 = { 8b 4f fc 48 c1 e0 20 48 09 c8 48 c1 e8 09 48 f7 e5 8b 47 f8 48 c1 ea 0b 69 f2 00 ca 9a 3b 29 f1 89 57 fc 48 8d 77 f8 48 c1 e1 20 48 09 c1 48 89 c8 48 c1 e8 09 48 f7 e5 48 c1 ea 0b 48 69 c2 00 ca 9a 3b 48 29 c1 89 57 f8 48 89 c8 48 89 f7 48 83 c3 02 75 ?? }
        // 24 instructions, picblockhash 0xb5f2f4ac46109987
        $b2 = { 41 57 41 56 41 54 56 57 55 53 48 83 ec 50 49 89 d6 8a 5a 39 31 ff 31 d2 80 fb 01 0f 95 c2 b8 00 00 00 00 48 19 c0 48 09 d0 80 fb 01 48 0f 44 c7 49 89 cf 48 83 c0 01 41 ba 00 00 00 00 48 83 f8 01 77 ?? }
        // 24 instructions, picblockhash 0xec70267bc09c0c66
        $b3 = { 8b 3e 8b 46 04 48 8d 3c bf 48 01 ef 89 3e 48 c1 ef 20 48 8d 04 80 48 01 f8 89 46 04 48 c1 e8 20 8b 6e 08 48 8d 6c ad 00 48 01 c5 89 6e 08 48 c1 ed 20 8b 46 0c 48 8d 04 80 48 01 e8 89 46 0c 48 83 c6 10 48 89 c5 48 c1 ed 20 48 83 c2 04 75 ?? }
        // 23 instructions, picblockhash 0xbdd671aa52d04d6e
        $b4 = { 41 8b 1f 41 8b 7f 04 48 8d 1c 9b 48 8d 14 5a 41 89 17 48 c1 ea 20 48 8d 1c bf 48 8d 14 5a 41 89 57 04 48 c1 ea 20 41 8b 5f 08 48 8d 1c 9b 48 8d 14 5a 41 89 57 08 48 c1 ea 20 41 8b 5f 0c 48 8d 1c 9b 48 8d 14 5a 41 89 57 0c 49 83 c7 10 48 c1 ea 20 48 83 c0 04 75 ?? }
        // 23 instructions, picblockhash 0xa45aa2f8745d6af3
        $b5 = { 44 89 4c 24 2c 4c 89 44 24 20 48 89 4c 24 38 4c 8d 7c 24 40 48 8d 94 24 e0 00 00 00 41 b8 a0 00 00 00 4c 89 f9 e8 ?? ?? ?? ?? 48 c7 84 24 90 01 00 00 01 00 00 00 c7 84 24 98 01 00 00 01 00 00 00 0f 57 c0 0f 11 84 24 9c 01 00 00 0f 11 84 24 ac 01 00 00 0f 11 84 24 bc 01 00 00 0f 11 84 24 cc 01 00 00 0f 11 84 24 dc 01 00 00 0f 11 84 24 ec 01 00 00 0f 11 84 24 fc 01 00 00 0f 11 84 24 0c 02 00 00 0f 11 84 24 1c 02 00 00 0f 11 84 24 28 02 00 00 66 85 f6 78 ?? }
    condition:
        3 of them
}

rule rustc_std_1_48_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.48.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.48.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 18 instructions, picblockhash 0x8a73646f1c482c83
        $b0 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 58 4d 89 c4 48 89 54 24 38 48 89 4c 24 30 49 8b 48 20 49 8b 40 28 ba 22 00 00 00 ff 50 20 84 c0 0f 85 ?? ?? ?? ?? }
        // 17 instructions, picblockhash 0xfb3260bfaf075118
        $b1 = { 48 89 54 24 10 55 56 57 53 48 83 ec 38 48 8d aa 80 00 00 00 0f 29 74 24 20 48 8d 4d d8 e8 ?? ?? ?? ?? 0f 28 74 24 20 48 83 c4 38 5b 5f 5e 5d c3 }
        // 17 instructions, picblockhash 0xd3c04aadf41e23de
        $b2 = { 48 89 54 24 10 55 56 57 53 48 83 ec 38 48 8d aa 80 00 00 00 0f 29 74 24 20 48 8d 4d f0 e8 ?? ?? ?? ?? 0f 28 74 24 20 48 83 c4 38 5b 5f 5e 5d c3 }
        // 16 instructions, picblockhash 0x72cf451341fa5086
        $b3 = { 0f 28 05 ?? ?? ?? ?? 0f 11 00 0f 11 70 10 48 89 58 20 48 c7 40 28 00 00 00 00 48 89 70 30 48 c7 40 38 00 00 00 00 48 89 78 40 48 c7 40 48 00 00 00 00 0f 28 75 20 48 81 c4 b8 00 00 00 5b 5f 5e 5d c3 }
        // 16 instructions, picblockhash 0x1715ba01030f2611
        $b4 = { 89 f8 83 cf 01 44 0f bd f7 41 83 f6 1c 41 c1 ee 02 41 83 f6 07 48 bb 00 00 00 00 05 00 00 00 48 09 c3 b8 03 00 00 00 bd 01 00 00 00 ba 5c 00 00 00 89 c0 48 8d 0d ?? ?? ?? ?? 48 63 04 81 48 01 c8 ff e0 }
        // 15 instructions, picblockhash 0x76f9615b3bd2a8ff
        $b5 = { 41 57 41 56 56 57 55 53 48 83 ec 28 48 89 d6 48 89 cf 48 8b 4a 20 48 8b 42 28 ba 27 00 00 00 ff 50 20 84 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_49_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.49.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.49.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 15 instructions, picblockhash 0x187c9914cdf9689b
        $b0 = { 48 83 ec 58 48 8b 01 4c 8b 41 08 0f 10 02 0f 10 4a 10 0f 10 52 20 0f 29 54 24 40 0f 29 4c 24 30 0f 29 44 24 20 48 8d 54 24 20 48 89 c1 41 ff 50 50 90 48 83 c4 58 c3 }
        // 11 instructions, picblockhash 0x697ff3705052ccc8
        $b1 = { 48 89 c3 48 0f ac cb 08 48 89 ca 48 c1 ea 08 48 c1 e1 38 89 ff 48 c1 e7 18 81 e3 ff ff ff 00 48 09 cb 48 09 fb eb ?? }
        // 11 instructions, picblockhash 0xbb18e2b07e01509a
        $b2 = { 56 48 83 ec 20 48 89 ce 48 8b 02 4c 8b 52 08 48 89 c2 41 ff 52 28 48 89 f0 48 83 c4 20 5e c3 }
        // 9 instructions, picblockhash 0x17fe4c4bab2c9ec3
        $b3 = { 48 89 5d 20 44 88 75 28 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 0d ?? ?? ?? ?? 4c 8d 0d ?? ?? ?? ?? 4c 8d 45 20 ba 2b 00 00 00 e8 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0xc3bd748400110214
        $b4 = { 48 89 f9 48 89 da 41 b8 ff ff ff ff 45 31 c9 ff d6 0f b6 43 08 84 c0 0f 85 ?? ?? ?? ?? }
        // 7 instructions, picblockhash 0x2f3ee0d86370b2eb
        $b5 = { ba 19 00 00 00 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 89 d6 48 85 c0 49 0f 44 f4 48 89 35 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_50_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.50.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.50.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 13 instructions, picblockhash 0xfe222fc50230dc8c
        $b0 = { 31 ff 48 83 fb 09 40 0f 97 c7 48 83 fb 0a 48 8d 5b 01 49 0f 43 df 4c 89 e9 e8 ?? ?? ?? ?? 48 8b 35 ?? ?? ?? ?? 48 89 3d ?? ?? ?? ?? 48 8b 05 ?? ?? ?? ?? 48 85 c0 74 ?? }
        // 12 instructions, picblockhash 0xed06e410e52bbd51
        $b1 = { 48 83 ec 28 48 8d 0d ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? ba 1c 00 00 00 41 b9 13 00 00 00 e8 ?? ?? ?? ?? 48 85 c0 48 8d 05 ?? ?? ?? ?? 48 0f 45 c2 48 89 05 ?? ?? ?? ?? 48 83 c4 28 c3 }
        // 12 instructions, picblockhash 0x8b4df5805707a69f
        $b2 = { 48 83 ec 28 48 8d 0d ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? ba 08 00 00 00 41 b9 17 00 00 00 e8 ?? ?? ?? ?? 48 85 c0 48 8d 05 ?? ?? ?? ?? 48 0f 45 c2 48 89 05 ?? ?? ?? ?? 48 83 c4 28 c3 }
        // 12 instructions, picblockhash 0xeff73fb9eef3ece3
        $b3 = { 48 83 ec 28 48 8d 0d ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? ba 05 00 00 00 41 b9 13 00 00 00 e8 ?? ?? ?? ?? 48 85 c0 48 8d 05 ?? ?? ?? ?? 48 0f 45 c2 48 89 05 ?? ?? ?? ?? 48 83 c4 28 c3 }
        // 12 instructions, picblockhash 0x17595e02bd4edfef
        $b4 = { 48 83 ec 28 48 8d 0d ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? ba 08 00 00 00 41 b9 14 00 00 00 e8 ?? ?? ?? ?? 48 85 c0 48 8d 05 ?? ?? ?? ?? 48 0f 45 c2 48 89 05 ?? ?? ?? ?? 48 83 c4 28 c3 }
        // 12 instructions, picblockhash 0x2433711fd3c66352
        $b5 = { 48 83 ec 28 48 8d 0d ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? ba 1c 00 00 00 41 b9 0d 00 00 00 e8 ?? ?? ?? ?? 48 85 c0 48 8d 05 ?? ?? ?? ?? 48 0f 45 c2 48 89 05 ?? ?? ?? ?? 48 83 c4 28 c3 }
    condition:
        3 of them
}

rule rustc_std_1_51_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.51.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.51.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 21 instructions, picblockhash 0xcefa6cf1eb040ce3
        $b0 = { 41 0f b7 54 0c 02 66 0f 6e d2 66 0f 6f 1d ?? ?? ?? ?? 66 0f db d3 66 0f 6f 25 ?? ?? ?? ?? 66 0f 64 d4 66 0f 60 d2 66 0f 61 d2 66 0f 70 d2 d4 66 0f 6f 2d ?? ?? ?? ?? 66 0f db d5 66 0f d4 ca 41 0f b7 0c 0c 66 0f 6e d1 66 0f db d3 66 0f 64 d4 66 0f 60 d2 66 0f 61 d2 66 0f 70 d2 d4 66 0f db d5 66 0f d4 c2 }
        // 21 instructions, picblockhash 0x5428040edabfaeb6
        $b1 = { 41 0f b7 6c 14 02 66 0f 6e d5 66 0f 6f 1d ?? ?? ?? ?? 66 0f db d3 66 0f 6f 25 ?? ?? ?? ?? 66 0f 64 d4 66 0f 60 d2 66 0f 61 d2 66 0f 70 d2 d4 66 0f 6f 2d ?? ?? ?? ?? 66 0f db d5 66 0f d4 ca 41 0f b7 14 14 66 0f 6e d2 66 0f db d3 66 0f 64 d4 66 0f 60 d2 66 0f 61 d2 66 0f 70 d2 d4 66 0f db d5 66 0f d4 c2 }
        // 11 instructions, picblockhash 0xfcbc10fcf7def331
        $b2 = { 48 29 d0 41 8b 4f 38 31 ff 80 f9 03 0f 44 cf 0f b6 c9 48 8d 15 ?? ?? ?? ?? 48 63 0c 8a 48 01 d1 48 89 c6 ff e1 }
        // 9 instructions, picblockhash 0x6f7a9519fcef6e5e
        $b3 = { 48 83 c3 01 48 39 eb 48 89 de 49 0f 44 f2 49 0f 45 da 48 89 d9 48 01 c1 48 89 f3 e9 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x2c70f5f3dc5b1423
        $b4 = { 0f b6 19 48 83 c1 01 80 e3 c0 31 ff 80 fb 80 40 0f 95 c7 48 01 fa 48 39 cd 75 ?? }
        // 9 instructions, picblockhash 0xd4d57ef906ca7a42
        $b5 = { 48 83 c5 01 4c 39 fd 48 89 eb 48 0f 44 de 48 0f 45 ee 48 89 e9 48 01 c1 48 89 dd e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_52_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.52.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.52.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 26 instructions, picblockhash 0xa2013cb6b3b99a90
        $b0 = { 8d 81 22 59 fd ff 83 f8 21 41 0f 97 c0 8d 91 cb 48 fd ff 83 fa 0a 0f 97 c2 89 cb 81 e3 fe ff 1f 00 81 fb 1e b8 02 00 66 0f 6e c1 66 0f 70 c0 00 66 0f fe 05 ?? ?? ?? ?? 0f 95 c0 66 0f ef 05 ?? ?? ?? ?? 66 0f 6f 0d ?? ?? ?? ?? 66 0f 66 c8 0f 50 f9 40 80 ff 01 b3 01 80 db ff 44 20 c2 20 c2 81 f9 f0 01 0e 00 0f 92 c0 20 d0 20 d8 }
        // 21 instructions, picblockhash 0x16111f816cd3b104
        $b1 = { 41 57 41 56 56 57 53 48 83 ec 20 49 89 d7 49 89 ce 8a 5a 39 31 c9 31 d2 80 fb 01 0f 95 c2 b8 00 00 00 00 48 19 c0 48 09 d0 80 fb 01 48 0f 44 c1 48 83 c0 01 48 83 f8 02 73 ?? }
        // 18 instructions, picblockhash 0x1c28c6fefd385ce7
        $b2 = { c1 e8 12 24 07 0c f0 88 44 24 24 89 d0 c1 e8 0c 24 3f 0c 80 88 44 24 25 89 d0 c1 e8 06 24 3f 0c 80 88 44 24 26 80 e2 3f 80 ca 80 88 54 24 27 bf 04 00 00 00 }
        // 17 instructions, picblockhash 0x246895c1707e7cfc
        $b3 = { 41 83 e6 1f 41 c1 e6 06 41 83 e7 3f 45 09 f7 48 83 c6 fd 41 81 c7 00 fc 00 00 41 0f b7 d7 44 09 ea 81 c2 00 00 01 00 48 89 f9 e8 ?? ?? ?? ?? 48 8b 4f 08 48 8b 47 10 48 89 ca 48 29 c2 48 39 f2 73 ?? }
        // 16 instructions, picblockhash 0x1db6cbd802a5d705
        $b4 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 28 49 89 d7 48 89 cb 48 8b 8c 24 b0 00 00 00 48 8b ac 24 a8 00 00 00 48 89 ea 48 29 ca 76 ?? }
        // 16 instructions, picblockhash 0x01016bafb9659d5c
        $b5 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 58 48 89 ce 48 8b 3a 4c 8b 6a 08 0f b7 6a 10 4c 8d 74 24 40 4c 8d 64 24 28 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_53_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.53.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.53.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 24 instructions, picblockhash 0xb7ba4dec544f66e5
        $b0 = { 48 8d 1d ?? ?? ?? ?? 48 89 d9 e8 ?? ?? ?? ?? 48 89 5d d8 40 88 75 1f 48 8d 45 1f 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 8d 05 ?? ?? ?? ?? 48 89 45 e0 48 c7 45 e8 01 00 00 00 48 c7 45 f0 00 00 00 00 4c 89 75 00 48 c7 45 08 01 00 00 00 48 8d 55 e0 4c 89 f9 ff d7 48 89 c6 48 89 d7 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 40 80 fe 03 75 ?? }
        // 22 instructions, picblockhash 0xd94ba72196c00528
        $b1 = { 48 85 c9 48 8d 15 ?? ?? ?? ?? 48 0f 45 d1 b9 09 00 00 00 48 0f 45 c8 48 89 55 d8 48 89 4d e0 48 8d 45 d8 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 02 00 00 00 48 c7 45 b8 00 00 00 00 48 8d 45 e8 48 89 45 c8 48 c7 45 d0 01 00 00 00 48 8d 4d a8 e8 ?? ?? ?? ?? f0 48 83 2e 01 75 ?? }
        // 21 instructions, picblockhash 0x4fbc18d9c451f47f
        $b2 = { 49 83 c6 03 48 8b 07 41 83 e7 3f 41 c1 e7 18 89 d9 c1 e1 0a 81 e1 00 00 3f 00 44 09 f9 c1 eb 04 81 e3 00 3f 00 00 09 cb 8d 0c 2b 81 c1 f0 80 80 80 89 0c 10 48 8b 47 08 48 8b 57 10 48 83 c2 04 48 89 57 10 48 29 d0 48 39 f0 72 ?? }
        // 17 instructions, picblockhash 0xfff9c4859d6a63df
        $b3 = { 41 57 41 56 41 54 56 57 55 53 48 83 ec 20 4c 89 c6 49 89 d6 48 89 cf 48 8b 09 48 8b 57 10 45 31 e4 b8 00 00 00 00 48 83 fa 03 72 ?? }
        // 16 instructions, picblockhash 0x1e3efae0d0b51fab
        $b4 = { 55 56 48 83 ec 68 48 8d 6c 24 60 48 c7 45 00 fe ff ff ff 0f 10 01 0f 10 49 10 0f 10 51 20 0f 29 55 e0 0f 29 4d d0 0f 29 45 c0 48 8d 4d f8 48 8d 55 c0 e8 ?? ?? ?? ?? 3c 03 75 ?? }
        // 15 instructions, picblockhash 0x4ef4a90db0bd709b
        $b5 = { 48 03 13 48 89 d1 4c 89 f2 49 89 f0 e8 ?? ?? ?? ?? 48 01 73 10 48 89 77 08 48 c7 07 00 00 00 00 48 89 f8 48 83 c4 28 5b 5f 5e 41 5e c3 }
    condition:
        3 of them
}

rule rustc_std_1_54_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.54.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.54.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 16 instructions, picblockhash 0x79bdeaeb08f37a2e
        $b0 = { 49 89 fc 49 c1 ec 3f 48 85 ff 48 8d 0d ?? ?? ?? ?? 48 8d 35 ?? ?? ?? ?? 48 0f 48 f1 04 fe 3c 03 0f b6 c0 b9 03 00 00 00 0f 42 c8 0f b6 c1 48 8d 0d ?? ?? ?? ?? 48 63 04 81 48 01 c8 ff e0 }
        // 13 instructions, picblockhash 0xa73a2b4e8e64e4bf
        $b1 = { 0f b6 c0 48 0d 00 0e 00 00 48 8d 15 ?? ?? ?? ?? 48 83 c4 38 5b 5d 5f 5e 41 5c 41 5d 41 5e 41 5f c3 }
        // 9 instructions, picblockhash 0xd1885d0aa3b2636f
        $b2 = { 48 8b 0e 48 c7 41 28 00 00 00 00 48 89 41 30 0f 28 05 ?? ?? ?? ?? 0f 11 41 38 66 c7 41 48 01 00 48 83 c4 20 5e 48 ff 25 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0x838b8d16091fbcd8
        $b3 = { 43 0f b6 5c 22 01 4a 8d 2c 27 48 83 c5 02 48 89 6e 10 8d 6b d0 49 83 c4 01 40 80 fd 0a 72 ?? }
        // 8 instructions, picblockhash 0xd8d27331fe15ec16
        $b4 = { 41 0f b6 1c 01 48 8d 2c 07 48 83 c5 02 48 89 6e 10 8d 6b d0 48 83 c0 01 40 80 fd 0a 72 ?? }
        // 6 instructions, picblockhash 0x9c40a398f261a884
        $b5 = { 4c 8d 0c 0f 49 83 c1 01 49 89 fa 49 29 d2 49 83 c2 01 31 c0 }
    condition:
        3 of them
}

rule rustc_std_1_55_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.55.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.55.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 18 instructions, picblockhash 0x48addad66a231b24
        $b0 = { 48 83 ec 68 48 8d 05 ?? ?? ?? ?? 48 89 44 24 38 48 c7 44 24 40 01 00 00 00 48 c7 44 24 48 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 00 00 00 00 48 8d 4c 24 20 48 8d 54 24 38 e8 ?? ?? ?? ?? 48 89 54 24 30 48 89 44 24 28 48 8d 4c 24 28 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 14 instructions, picblockhash 0x2f8f7d66cad4b66a
        $b1 = { 41 57 41 56 41 54 56 57 55 53 48 83 ec 70 49 89 cc 48 8b 09 4c 89 e0 48 85 c9 48 0f 44 c1 0f 84 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0xc4c4541d8ca49319
        $b2 = { 41 57 41 56 56 57 53 48 83 ec 40 48 89 ce 4c 8b 59 08 48 8b 49 10 4c 39 d9 0f 83 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x199b9d9520ea8844
        $b3 = { 48 8b 0e 48 c7 41 28 00 00 00 00 48 89 41 30 0f 28 05 ?? ?? ?? ?? 0f 11 41 38 c6 41 48 00 48 83 c4 20 5e 48 ff 25 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0xe10bbd455c6b5b73
        $b4 = { 49 8b 4c 24 18 41 8b 54 24 20 4c 89 44 24 30 4c 89 4c 24 38 48 89 44 24 40 48 89 4c 24 48 89 54 24 50 48 8d 4c 24 30 e8 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0x2c68ebddda303ac4
        $b5 = { 41 0f b6 6c 02 01 49 8d 1c 03 48 83 c3 02 49 89 5c 24 10 8d 5d d0 48 83 c0 01 80 fb 0a 72 ?? }
    condition:
        3 of them
}

rule rustc_std_1_56_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.56.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.56.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 31 instructions, picblockhash 0xdbe85283854fef2f
        $b0 = { 8d 81 22 59 fd ff 83 f8 22 0f 93 c0 8d 91 cb 48 fd ff 83 fa 0b 0f 93 c2 20 c2 89 c8 25 fe ff 1f 00 3d 1e b8 02 00 0f 95 c0 8d 99 5e 31 fd ff 83 fb 0e 0f 93 c3 20 c3 20 d3 8d 81 1f 14 fd ff 3d 1f 0c 00 00 0f 93 c0 8d 91 e2 05 fd ff 81 fa e2 05 00 00 41 0f 93 c0 41 20 c0 8d 81 b5 ec fc ff 3d b5 ed 0a 00 0f 93 c2 44 20 c2 20 da 81 f9 f0 01 0e 00 0f 92 c0 20 d0 }
        // 10 instructions, picblockhash 0x3cc12dbffddd722c
        $b1 = { 48 89 54 24 10 55 41 57 41 56 56 57 53 48 83 ec 28 48 8d 6a 20 0f 0b }
        // 10 instructions, picblockhash 0xa7ece9027a3c5ff8
        $b2 = { 55 56 48 83 ec 58 48 8d 6c 24 50 48 c7 45 00 fe ff ff ff 48 89 ce 48 8b 09 48 b8 ff ff ff ff ff ff ff 7f 48 39 c1 73 ?? }
        // 9 instructions, picblockhash 0x9428b9c8295bcb7e
        $b3 = { 8a 05 ?? ?? ?? ?? 48 83 c4 28 5b 5f 5e 41 5e 41 5f 5d c3 }
        // 9 instructions, picblockhash 0x8e86ad4d9e986d71
        $b4 = { 41 57 41 56 56 57 53 48 81 ec a0 00 00 00 49 89 ce 4d 85 c9 74 ?? }
        // 9 instructions, picblockhash 0x5279df717e0b6517
        $b5 = { 0f b6 18 48 83 c0 01 80 e3 c0 31 ff 80 fb 80 40 0f 95 c7 48 01 fa 48 39 e8 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_57_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.57.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.57.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 30 instructions, picblockhash 0x8e428f3ebc873446
        $b0 = { c6 45 3c 00 c7 45 38 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 c7 45 e0 01 00 00 00 48 c7 45 e8 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 c7 45 00 00 00 00 00 48 8d 45 d8 48 89 45 08 48 8d 05 ?? ?? ?? ?? 48 89 45 10 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 02 00 00 00 48 c7 45 b8 00 00 00 00 48 8d 45 08 48 89 45 c8 48 c7 45 d0 01 00 00 00 48 8d 4d 38 48 8d 55 a8 e8 ?? ?? ?? ?? 48 89 45 18 48 89 55 20 48 8d 4d 18 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 15 instructions, picblockhash 0x48d8bfb448edb033
        $b1 = { 48 89 54 24 10 55 56 48 83 ec 28 48 8d aa 80 00 00 00 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 8d 88 38 00 00 00 e8 ?? ?? ?? ?? 90 48 83 c4 28 5e 5d c3 }
        // 13 instructions, picblockhash 0x0de7f25b2460fb02
        $b2 = { 55 56 48 81 ec c8 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 40 fe ff ff ff 48 89 ce 48 89 4d 30 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 8a 80 68 00 00 00 3c 01 74 ?? }
        // 11 instructions, picblockhash 0x84db179d9663c787
        $b3 = { c6 45 3f 01 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 8d 88 38 00 00 00 48 8d 15 ?? ?? ?? ?? e8 ?? ?? ?? ?? 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 c6 80 68 00 00 00 01 }
        // 11 instructions, picblockhash 0xcc413aed7b79fd0a
        $b4 = { 55 56 48 83 ec 38 48 8d 6c 24 30 48 c7 45 00 fe ff ff ff 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 8a 80 68 00 00 00 3c 01 74 ?? }
        // 9 instructions, picblockhash 0x23c160c12544384d
        $b5 = { 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 89 b0 40 00 00 00 48 c7 80 38 00 00 00 00 00 00 00 48 81 c4 c8 00 00 00 5e 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_58_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.58.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.58.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 30 instructions, picblockhash 0x16e399b9f71895f5
        $b0 = { c6 45 44 00 c7 45 40 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 e0 48 c7 45 e8 01 00 00 00 48 c7 45 f0 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 00 48 c7 45 08 00 00 00 00 48 8d 45 e0 48 89 45 10 48 8d 05 ?? ?? ?? ?? 48 89 45 18 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 c7 45 b8 02 00 00 00 48 c7 45 c0 00 00 00 00 48 8d 45 10 48 89 45 d0 48 c7 45 d8 01 00 00 00 48 8d 4d 40 48 8d 55 b0 e8 ?? ?? ?? ?? 48 89 45 20 48 89 55 28 48 8d 4d 20 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 20 instructions, picblockhash 0x75f862ad0144dc1c
        $b1 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 78 48 89 d7 48 89 4c 24 30 49 8b 58 20 49 8b 70 28 48 8b 46 20 48 89 d9 ba 22 00 00 00 49 89 c7 ff d0 84 c0 74 ?? }
        // 14 instructions, picblockhash 0x3a4b7cb5647a5f01
        $b2 = { 55 56 57 48 81 ec d0 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 48 fe ff ff ff 48 89 cf 48 89 4d 38 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 8a 80 78 00 00 00 3c 01 0f 84 ?? ?? ?? ?? }
        // 13 instructions, picblockhash 0xbd4e3b27381ca51b
        $b3 = { 48 89 d9 ba 22 00 00 00 4c 89 f8 48 83 c4 78 5b 5d 5f 5e 41 5c 41 5d 41 5e 41 5f 48 ff e0 }
        // 11 instructions, picblockhash 0x865a73644904b30c
        $b4 = { 8b 05 ?? ?? ?? ?? 65 48 8b 14 25 58 00 00 00 48 8b 04 c2 48 8b 90 38 00 00 00 48 c1 e1 04 48 8d b0 50 00 00 00 48 89 34 0a 48 8d 35 ?? ?? ?? ?? 48 89 74 0a 08 48 83 80 48 00 00 00 01 c6 80 78 00 00 00 01 }
        // 11 instructions, picblockhash 0xe5177f9277af764b
        $b5 = { 0f b6 48 03 83 e6 07 c1 e6 12 41 c1 e3 06 83 e1 3f 44 09 d9 09 f1 48 89 ce 81 fe 00 00 11 00 4c 89 c7 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_59_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.59.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.59.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 37 instructions, picblockhash 0xae1a4fdeee1fd381
        $b0 = { 55 56 57 53 48 81 ec b8 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 30 fe ff ff ff c6 45 2c 00 c7 45 28 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 01 00 00 00 48 c7 45 b0 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 c0 48 c7 45 c8 00 00 00 00 48 8d 45 a0 48 89 45 00 48 8d 05 ?? ?? ?? ?? 48 89 45 08 48 8d 45 28 48 89 45 10 c6 45 18 04 48 8d 05 ?? ?? ?? ?? 48 89 45 d0 48 c7 45 d8 02 00 00 00 48 c7 45 e0 00 00 00 00 48 89 e8 48 89 45 f0 48 c7 45 f8 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d 10 4c 8d 45 d0 e8 ?? ?? ?? ?? 8a 4d 18 84 c0 74 ?? }
        // 37 instructions, picblockhash 0x4622abc5bec023bd
        $b1 = { 55 41 56 56 57 53 48 81 ec a0 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 18 fe ff ff ff 48 89 d6 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 89 4d f8 48 89 45 00 48 89 55 08 48 8d 05 ?? ?? ?? ?? 48 89 45 10 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 04 00 00 00 48 c7 45 b8 00 00 00 00 48 8d 45 e8 48 89 45 c8 48 c7 45 d0 03 00 00 00 49 8b 78 48 4c 8d 75 a8 48 89 f1 4c 89 f2 ff d7 48 89 55 e0 48 89 45 d8 3c 04 74 ?? }
        // 31 instructions, picblockhash 0x2a463cf61d2ba005
        $b2 = { 48 8b 46 10 48 8b 4e 18 48 83 c1 ff 48 85 c0 48 8d 15 ?? ?? ?? ?? 48 0f 45 d0 b8 09 00 00 00 48 0f 45 c1 48 89 55 d8 48 89 45 e0 48 8d 45 d8 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 8d 45 10 48 89 45 f8 c6 45 00 04 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 02 00 00 00 48 c7 45 b8 00 00 00 00 48 8d 45 e8 48 89 45 c8 48 c7 45 d0 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d f8 4c 8d 45 a8 e8 ?? ?? ?? ?? 8a 4d 00 84 c0 74 ?? }
        // 31 instructions, picblockhash 0x4d8b93e102295d22
        $b3 = { 48 89 7d 40 c6 45 3c 00 c7 45 38 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 c7 45 b8 01 00 00 00 48 c7 45 c0 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 d0 48 c7 45 d8 00 00 00 00 48 8d 45 b0 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 45 e8 48 8d 45 38 48 89 45 20 c6 45 28 04 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 c7 45 f8 02 00 00 00 48 c7 45 00 00 00 00 00 48 8d 45 e0 48 89 45 10 48 c7 45 18 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d 20 4c 8d 45 f0 e8 ?? ?? ?? ?? 8a 4d 28 84 c0 74 ?? }
        // 30 instructions, picblockhash 0x164d2aee716f2e5f
        $b4 = { 55 56 57 48 81 ec 90 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 08 fe ff ff ff c6 45 04 00 c7 45 00 00 00 00 00 48 89 4d e0 48 8d 45 e0 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 89 e8 48 89 45 e8 c6 45 f0 04 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 02 00 00 00 48 c7 45 b0 00 00 00 00 48 8d 45 d0 48 89 45 c0 48 c7 45 c8 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d e8 4c 8d 45 a0 e8 ?? ?? ?? ?? 8a 4d f0 84 c0 74 ?? }
        // 24 instructions, picblockhash 0x57f0d64319717474
        $b5 = { 48 8d 0d ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 88 5d d8 48 8d 45 d8 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 8d 05 ?? ?? ?? ?? 48 89 45 e8 48 c7 45 f0 01 00 00 00 48 c7 45 f8 00 00 00 00 4c 89 75 08 48 c7 45 10 01 00 00 00 48 8d 55 e8 48 89 f1 ff d7 48 89 c6 48 89 d7 48 8d 0d ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 89 7d f0 48 89 75 e8 40 80 fe 04 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_60_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.60.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.60.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 36 instructions, picblockhash 0x087e97210b77221f
        $b0 = { 55 41 56 56 57 53 48 81 ec 90 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 08 fe ff ff ff 48 89 d6 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 89 4d e0 48 89 45 e8 48 89 55 f0 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 04 00 00 00 48 c7 45 b0 00 00 00 00 48 8d 45 d0 48 89 45 c0 48 c7 45 c8 03 00 00 00 49 8b 78 48 4c 8d 75 a0 48 89 f1 4c 89 f2 ff d7 48 89 45 00 48 85 c0 74 ?? }
        // 31 instructions, picblockhash 0x6498fed58b914832
        $b1 = { 4c 89 4d 38 c6 45 34 00 c7 45 30 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 c7 45 b8 01 00 00 00 48 c7 45 c0 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 d0 48 c7 45 d8 00 00 00 00 48 8d 45 b0 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 45 e8 48 8d 45 30 48 89 45 20 48 c7 45 28 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 c7 45 f8 02 00 00 00 48 c7 45 00 00 00 00 00 48 8d 45 e0 48 89 45 10 48 c7 45 18 01 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d 20 4c 8d 45 f0 e8 ?? ?? ?? ?? 48 8b 4d 28 84 c0 74 ?? }
        // 25 instructions, picblockhash 0x734b37eaf97e173d
        $b2 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 68 04 00 00 48 8d ac 24 80 00 00 00 48 c7 85 e0 03 00 00 fe ff ff ff 48 89 8d d8 03 00 00 31 db 48 8d 4d a8 41 b8 00 04 00 00 31 d2 e8 ?? ?? ?? ?? 48 c7 85 c0 03 00 00 02 00 00 00 0f 57 c0 0f 11 85 c8 03 00 00 41 be 00 02 00 00 41 bd 02 00 00 00 4c 8b 25 ?? ?? ?? ?? 49 81 fe 01 02 00 00 73 ?? }
        // 22 instructions, picblockhash 0x3b484f2d98fdfab2
        $b3 = { 48 8b 06 0f 57 c0 0f 11 45 f8 48 c7 45 f0 01 00 00 00 48 8d 4d f0 48 89 4d e0 0f 10 00 0f 10 48 10 0f 10 50 20 0f 29 55 c0 0f 29 4d b0 0f 29 45 a0 48 8d 15 ?? ?? ?? ?? 48 8d 4d e0 4c 8d 45 a0 e8 ?? ?? ?? ?? 48 8d 46 08 48 8b 4d 00 48 89 48 10 0f 10 45 f0 0f 11 00 48 8b 38 }
        // 22 instructions, picblockhash 0x55cee8cc887a9573
        $b4 = { 55 48 81 ec 90 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 08 fe ff ff ff 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 01 00 00 00 48 c7 45 b8 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 c8 48 c7 45 d0 00 00 00 00 48 89 45 d8 48 8d 05 ?? ?? ?? ?? 48 89 45 e0 48 8d 45 a8 48 89 45 e8 48 89 4d 00 48 89 4d f0 c6 45 f8 00 48 8d 4d d8 e8 ?? ?? ?? ?? 0f 0b }
        // 16 instructions, picblockhash 0x94b4cb5b7a91515c
        $b5 = { ff 15 ?? ?? ?? ?? c6 45 00 01 48 89 e8 48 89 45 a0 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 d0 48 c7 45 d8 01 00 00 00 48 c7 45 e0 00 00 00 00 4c 89 75 f0 48 c7 45 f8 01 00 00 00 48 8d 55 d0 48 89 f1 ff d7 e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_61_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.61.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.61.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 16 instructions, picblockhash 0x574158852a8de078
        $b0 = { 48 89 54 24 10 55 56 57 53 48 83 ec 28 48 8d 6a 70 48 8d 4d c8 e8 ?? ?? ?? ?? 90 48 83 c4 28 5b 5f 5e 5d c3 }
        // 14 instructions, picblockhash 0x85dd51934bb7eb60
        $b1 = { 48 89 5d f8 48 8d 0d ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 45 c8 48 c7 45 d0 01 00 00 00 48 c7 45 d8 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 e8 48 c7 45 f0 00 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d c8 e8 ?? ?? ?? ?? eb ?? }
        // 14 instructions, picblockhash 0xb95c7fcd8939b498
        $b2 = { 55 56 57 48 81 ec d0 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 48 fe ff ff ff 48 89 cf 48 89 4d 38 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 8a 80 60 00 00 00 3c 01 0f 84 ?? ?? ?? ?? }
        // 12 instructions, picblockhash 0xf5ac19991274a008
        $b3 = { 0f 10 45 c8 0f 10 4d d8 0f 11 48 20 0f 11 40 10 0f 28 05 ?? ?? ?? ?? 0f 11 00 48 83 c4 78 5b 5f 5e 5d c3 }
        // 12 instructions, picblockhash 0xb734597da324a14b
        $b4 = { c7 44 24 38 00 00 00 00 b8 ff ff ff ff 48 39 c6 41 b8 ff ff ff ff 44 0f 42 c6 48 c7 44 24 20 00 00 00 00 4c 8d 4c 24 38 48 89 f9 48 89 da ff 15 ?? ?? ?? ?? 85 c0 74 ?? }
        // 11 instructions, picblockhash 0xe1e9e0df2f69bae4
        $b5 = { 8b 05 ?? ?? ?? ?? 65 48 8b 14 25 58 00 00 00 48 8b 04 c2 48 8b 90 38 00 00 00 48 c1 e1 04 48 8d b0 50 00 00 00 48 89 34 0a 48 8d 35 ?? ?? ?? ?? 48 89 74 0a 08 48 83 80 48 00 00 00 01 c6 80 60 00 00 00 01 }
    condition:
        3 of them
}

rule rustc_std_1_63_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.63.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.63.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 22 instructions, picblockhash 0x9e6acf6565dcb558
        $b0 = { ff 15 ?? ?? ?? ?? 48 c1 e0 20 48 83 c8 02 48 89 45 f8 48 89 e8 48 89 45 a0 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 8d 4d f8 48 89 4d b0 48 89 45 b8 48 8d 05 ?? ?? ?? ?? 48 89 45 c0 48 c7 45 c8 03 00 00 00 48 c7 45 d0 00 00 00 00 48 8d 45 a0 48 89 45 e0 48 c7 45 e8 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d c0 e8 ?? ?? ?? ?? 0f 0b }
        // 12 instructions, picblockhash 0x63d6ac9df6d3ecbd
        $b1 = { ff 15 ?? ?? ?? ?? 48 c1 e0 20 48 83 c8 02 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 0d ?? ?? ?? ?? 4c 8d 0d ?? ?? ?? ?? 4c 8d 45 e0 ba 30 00 00 00 e8 ?? ?? ?? ?? e9 ?? ?? ?? ?? }
        // 12 instructions, picblockhash 0x24a2438db0a65f9b
        $b2 = { 55 56 57 48 81 ec a0 00 00 00 48 8d ac 24 80 00 00 00 0f 29 75 10 48 c7 45 08 fe ff ff ff 48 8b 01 48 8b 38 48 c7 00 00 00 00 00 48 85 ff 74 ?? }
        // 11 instructions, picblockhash 0xd48c7bf40cae72a1
        $b3 = { ff 15 ?? ?? ?? ?? 48 c1 e0 20 48 83 c8 02 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 0d ?? ?? ?? ?? 4c 8d 0d ?? ?? ?? ?? 4c 8d 45 e0 ba 31 00 00 00 e8 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0xe47f725e1320a5dd
        $b4 = { ff 15 ?? ?? ?? ?? 48 c1 e0 20 48 83 c8 02 48 89 45 00 0f 29 75 c0 48 8d 4d c0 ba 10 00 00 00 ff 15 ?? ?? ?? ?? 84 c0 74 ?? }
        // 10 instructions, picblockhash 0x04de4f0e0fe5a18e
        $b5 = { 0f 57 f6 0f 29 75 c0 48 8d 55 c0 31 c9 41 b8 10 00 00 00 41 b9 02 00 00 00 ff 15 ?? ?? ?? ?? 89 c6 85 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_64_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.64.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.64.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 32 instructions, picblockhash 0x5c7feeb64b22ebeb
        $b0 = { 56 48 83 ec 50 48 89 d6 48 89 4c 24 40 48 83 c1 08 48 89 4c 24 48 48 8b 4a 20 48 8b 42 28 48 8d 15 ?? ?? ?? ?? 41 b8 09 00 00 00 ff 50 18 48 89 74 24 30 88 44 24 38 c6 44 24 39 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 74 24 30 4c 8d 4c 24 40 41 b8 0b 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 4c 8d 4c 24 48 41 b8 09 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 80 7c 24 39 00 8a 44 24 38 74 ?? }
        // 22 instructions, picblockhash 0x10514addf8e9f3e2
        $b1 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec b8 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 30 fe ff ff ff 4c 89 4d b8 4c 89 45 c0 88 55 2f 49 89 cc 4c 8b 31 b9 02 00 00 00 45 31 ff 48 8d 3d ?? ?? ?? ?? 4c 8d 2d ?? ?? ?? ?? 4d 85 f6 75 ?? }
        // 22 instructions, picblockhash 0x055e397712ee8139
        $b2 = { 56 48 83 ec 40 48 89 d6 48 89 4c 24 38 48 8b 4a 20 48 8b 42 28 48 8d 15 ?? ?? ?? ?? 41 b8 0d 00 00 00 ff 50 18 48 89 74 24 28 88 44 24 30 c6 44 24 31 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 28 4c 8d 4c 24 38 41 b8 04 00 00 00 e8 ?? ?? ?? ?? 80 7c 24 31 00 8a 44 24 30 74 ?? }
        // 19 instructions, picblockhash 0x17defdc67ce7e7c3
        $b3 = { 48 83 c0 01 48 89 44 24 40 48 8b 4e 20 48 8b 46 28 48 8d 15 ?? ?? ?? ?? 41 b8 04 00 00 00 ff 50 18 48 89 74 24 28 88 44 24 38 48 c7 44 24 30 00 00 00 00 c6 44 24 39 00 4c 8d 05 ?? ?? ?? ?? 48 8d 4c 24 28 48 8d 54 24 40 e8 ?? ?? ?? ?? 48 8b 44 24 30 8a 5c 24 38 48 85 c0 74 ?? }
        // 13 instructions, picblockhash 0x15ff11406083b011
        $b4 = { 4c 89 65 10 48 c7 45 18 01 00 00 00 49 83 fe 01 0f 94 45 d0 48 c7 45 c8 03 00 00 00 48 8d 55 c8 48 8b 4d c0 48 8b 45 b8 ff 50 20 48 8b 45 c8 48 89 45 18 48 8d 4d 10 e8 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0x7901c76d0e45776a
        $b5 = { 4c 89 f1 44 89 f2 83 e2 03 48 29 d1 48 89 45 10 c6 45 20 00 48 89 4d 18 4c 89 f0 48 8d 4d 12 f0 49 0f b1 0c 24 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_65_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.65.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.65.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 36 instructions, picblockhash 0x26a74178ff73377e
        $b0 = { 55 41 57 41 56 56 57 53 48 81 ec a8 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 20 fe ff ff ff 4d 89 c7 48 89 d7 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 45 d8 48 8d 05 ?? ?? ?? ?? 48 89 45 e0 48 89 4d e8 48 89 45 f0 48 89 55 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 00 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 04 00 00 00 48 c7 45 b8 00 00 00 00 48 8d 45 d8 48 89 45 c8 48 c7 45 d0 03 00 00 00 4c 8d 75 a8 48 89 f9 4c 89 f2 41 ff d0 48 85 c0 74 ?? }
        // 26 instructions, picblockhash 0x7262ccf481fa5b0c
        $b1 = { 48 89 54 24 10 55 41 57 41 56 56 57 53 48 83 ec 28 48 8d aa 80 00 00 00 48 8b 45 10 48 8b 48 ff 48 8b 40 07 48 8b 50 08 4c 8b 40 10 e8 ?? ?? ?? ?? 48 8b 4d 08 e8 ?? ?? ?? ?? 90 48 83 c4 28 5b 5f 5e 41 5e 41 5f 5d c3 }
        // 25 instructions, picblockhash 0x8aceb4726ec3dbf8
        $b2 = { ff 15 ?? ?? ?? ?? 48 c1 e0 20 48 83 c8 02 48 89 45 08 48 8d 45 08 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 8d 45 14 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 02 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 c7 45 b8 02 00 00 00 48 8d 45 d0 48 89 45 c0 48 c7 45 c8 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d a0 e8 ?? ?? ?? ?? 0f 0b }
        // 20 instructions, picblockhash 0x47ed19b8ea292b09
        $b3 = { ff 15 ?? ?? ?? ?? c6 45 1f 01 48 8d 45 1f 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 c7 45 e0 01 00 00 00 48 c7 45 e8 00 00 00 00 4c 89 75 f8 48 c7 45 00 01 00 00 00 48 8d 55 d8 48 89 f9 41 ff d7 48 89 c6 48 8d 0d ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 85 f6 0f 84 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x78f193413a1d2417
        $b4 = { ff 15 ?? ?? ?? ?? c6 45 1f 00 48 8d 45 1f 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 c7 45 e0 01 00 00 00 48 c7 45 e8 00 00 00 00 4c 89 75 f8 48 c7 45 00 01 00 00 00 48 8d 55 d8 48 89 f9 41 ff d7 48 89 c6 48 8d 0d ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 85 f6 74 ?? }
        // 12 instructions, picblockhash 0xf1250bee2a336dfd
        $b5 = { 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 c7 45 e0 01 00 00 00 48 c7 45 e8 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 c7 45 00 00 00 00 00 48 8d 55 d8 48 89 f9 41 ff d7 48 85 c0 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_66_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.66.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.66.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 36 instructions, picblockhash 0x8b14fb9845b6f151
        $b0 = { 55 41 57 41 56 56 57 53 48 81 ec 98 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 10 fe ff ff ff 4d 89 c7 49 89 d6 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 89 4d e0 48 89 45 e8 48 89 55 f0 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 04 00 00 00 48 c7 45 b0 00 00 00 00 48 8d 45 d0 48 89 45 c0 48 c7 45 c8 03 00 00 00 49 8b 70 48 48 8d 55 a0 4c 89 f1 ff d6 48 85 c0 74 ?? }
        // 21 instructions, picblockhash 0x7a9494cf11cca3cd
        $b1 = { 89 44 24 2c 48 8d 44 24 28 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 8d 4c 24 2c 48 89 4c 24 70 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 44 24 30 48 c7 44 24 38 02 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 c7 44 24 48 02 00 00 00 48 8d 44 24 60 48 89 44 24 50 48 c7 44 24 58 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 30 e8 ?? ?? ?? ?? 0f 0b }
        // 20 instructions, picblockhash 0xfbc01264318aab83
        $b2 = { 0f b6 05 ?? ?? ?? ?? 48 8b 47 48 88 5d ff 48 8d 4d ff 48 89 4d e8 48 8d 0d ?? ?? ?? ?? 48 89 4d f0 48 8d 0d ?? ?? ?? ?? 48 89 4d b8 48 c7 45 c0 01 00 00 00 48 c7 45 c8 00 00 00 00 48 8d 4d e8 48 89 4d d8 48 c7 45 e0 01 00 00 00 48 8d 55 b8 48 89 f1 ff d0 48 89 c6 80 7d f8 00 75 ?? }
        // 11 instructions, picblockhash 0xe58eedff33079ebe
        $b3 = { 56 57 48 83 ec 28 41 89 c9 41 c1 e1 0b ba 21 00 00 00 31 c0 4c 8d 05 ?? ?? ?? ?? 41 ba ff 00 00 00 41 bb 21 00 00 00 eb ?? }
        // 10 instructions, picblockhash 0x91252fb91bc99aaa
        $b4 = { 49 8b 0c 24 48 01 f1 4c 89 ea 49 89 f8 e8 ?? ?? ?? ?? 48 01 fe 49 89 74 24 10 49 83 c6 10 4d 39 f7 74 ?? }
        // 9 instructions, picblockhash 0xcd7b803a19d5eb68
        $b5 = { 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 c7 45 b8 01 00 00 00 48 c7 45 c0 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 d0 48 c7 45 d8 00 00 00 00 48 8d 15 ?? ?? ?? ?? eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_67_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.67.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.67.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 21 instructions, picblockhash 0xc8cbecaa904a0023
        $b0 = { 89 44 24 2c 48 8d 44 24 28 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 8d 4c 24 2c 48 89 4c 24 70 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 c7 44 24 48 02 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 30 48 c7 44 24 38 02 00 00 00 48 8d 44 24 60 48 89 44 24 50 48 c7 44 24 58 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 30 e8 ?? ?? ?? ?? 0f 0b }
        // 13 instructions, picblockhash 0x944877b1ff23f070
        $b1 = { 55 56 48 81 ec b8 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 30 fe ff ff ff 48 89 ce 48 89 4d 20 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 0f b6 80 88 00 00 00 83 f8 01 74 ?? }
        // 11 instructions, picblockhash 0xc61c312af3db44c0
        $b2 = { c6 45 2f 01 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 8d 88 78 00 00 00 48 8d 15 ?? ?? ?? ?? e8 ?? ?? ?? ?? 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 c6 80 88 00 00 00 01 }
        // 9 instructions, picblockhash 0xe46171e52e94ae07
        $b3 = { 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 89 b0 80 00 00 00 48 c7 80 78 00 00 00 00 00 00 00 48 81 c4 b8 00 00 00 5e 5d c3 }
        // 7 instructions, picblockhash 0xa771931cc87d6d69
        $b4 = { 8b 05 ?? ?? ?? ?? 65 48 8b 14 25 58 00 00 00 48 8b 04 c2 c6 80 88 00 00 00 02 48 8b 41 08 48 85 c0 74 ?? }
        // 7 instructions, picblockhash 0x7c2a7fc8f4261b6c
        $b5 = { 4d 89 c4 44 0f b7 42 18 4d 0f bf f0 48 8d 3c 0e 48 ff cf 48 85 ff 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_69_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.69.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.69.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 33 instructions, picblockhash 0xee61ffeef0e0d3f2
        $b0 = { 56 57 48 83 ec 48 48 89 d6 48 89 cf 48 8d 41 08 48 89 44 24 40 48 8b 0a 48 8b 42 08 48 8d 15 ?? ?? ?? ?? 41 b8 09 00 00 00 ff 50 18 48 89 74 24 30 88 44 24 38 c6 44 24 39 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 74 24 30 41 b8 0b 00 00 00 48 89 f1 49 89 f9 e8 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 4c 8d 4c 24 40 41 b8 09 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 80 7c 24 39 00 0f b6 44 24 38 74 ?? }
        // 23 instructions, picblockhash 0xf3b77141be4bec91
        $b1 = { 55 53 48 83 ec 58 48 8d 6c 24 50 48 c7 45 00 fe ff ff ff 48 89 d0 48 89 55 d8 48 8d 55 e0 41 0f 10 00 0f 11 45 e0 49 8b 58 10 48 89 5d f0 44 0f b6 41 20 45 31 c9 80 79 18 02 48 89 4d f8 4c 0f 45 c9 48 89 c1 e8 ?? ?? ?? ?? 89 c3 48 8b 45 f8 80 78 18 02 74 ?? }
        // 15 instructions, picblockhash 0x7d77cbc31a589743
        $b2 = { 41 57 41 56 41 54 56 57 53 48 83 ec 28 48 89 d7 49 89 cf 48 8b 0a 48 8b 72 08 4c 8b 42 10 45 31 d2 49 39 f0 73 ?? }
        // 10 instructions, picblockhash 0x42768311d4a28ffe
        $b3 = { 44 0f b6 47 10 4c 01 d6 48 01 c6 48 29 d6 48 ff c6 4a 8d 04 1a 48 ff c8 31 ff 41 80 f8 03 73 ?? }
        // 9 instructions, picblockhash 0x99e68e1654fb7699
        $b4 = { 41 0f b6 48 03 83 e2 07 c1 e2 12 c1 e5 06 83 e1 3f 09 e9 09 d1 81 f9 00 00 11 00 74 ?? }
        // 8 instructions, picblockhash 0x4e7579023c42b80c
        $b5 = { 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 4c 89 e1 4c 89 da 45 31 c0 4d 89 f1 e8 ?? ?? ?? ?? 0f 0b }
    condition:
        3 of them
}

rule rustc_std_1_70_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.70.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.70.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 36 instructions, picblockhash 0xff0b074ee0b73349
        $b0 = { 55 41 57 41 56 56 57 53 48 81 ec 98 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 10 fe ff ff ff 4c 89 c7 48 89 d6 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 89 4d e0 48 89 45 e8 48 89 55 f0 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 c7 45 b8 04 00 00 00 48 c7 45 a0 00 00 00 00 48 8d 45 d0 48 89 45 c0 48 c7 45 c8 03 00 00 00 4d 8b 70 48 48 8d 55 a0 48 89 f1 41 ff d6 48 85 c0 74 ?? }
        // 33 instructions, picblockhash 0xf304f6a509f37129
        $b1 = { 56 57 48 83 ec 48 48 89 d6 48 89 cf 48 8d 41 08 48 89 44 24 40 48 8b 0a 48 8b 42 08 48 8d 15 ?? ?? ?? ?? 41 b8 09 00 00 00 ff 50 18 48 89 74 24 30 88 44 24 38 c6 44 24 39 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 74 24 30 41 b8 0b 00 00 00 48 89 f1 49 89 f9 e8 ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 4c 8d 4c 24 40 41 b8 09 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 80 7c 24 39 00 0f b6 4c 24 38 74 ?? }
        // 24 instructions, picblockhash 0x25ada6ceedb0e7aa
        $b2 = { e8 ?? ?? ?? ?? 48 89 44 24 38 48 8d 44 24 28 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 44 24 70 48 89 44 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 8d 44 24 38 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 48 c7 84 24 98 00 00 00 04 00 00 00 48 c7 84 24 80 00 00 00 00 00 00 00 48 89 b4 24 a0 00 00 00 48 c7 84 24 a8 00 00 00 03 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 8c 24 80 00 00 00 e8 ?? ?? ?? ?? 0f 0b }
        // 23 instructions, picblockhash 0x9a6c20a231a70daf
        $b3 = { c6 44 24 2f 01 41 0f 10 06 0f 29 44 24 30 48 8d 4c 24 2f 48 89 4c 24 40 41 8b 4e 34 41 0f b6 56 38 89 84 24 80 00 00 00 89 8c 24 84 00 00 00 88 94 24 88 00 00 00 41 0f 10 46 10 0f 11 44 24 60 41 0f 10 46 20 0f 11 44 24 70 48 8d 4c 24 30 48 89 4c 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 4c 89 e2 4d 89 f8 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0xe3c3efd7574853e3
        $b4 = { 48 8b 43 18 48 8d 48 10 48 89 44 24 60 48 83 c0 14 48 8d 15 ?? ?? ?? ?? 48 89 54 24 68 48 89 4c 24 70 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 78 48 89 84 24 80 00 00 00 48 89 8c 24 88 00 00 00 48 c7 44 24 30 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 c7 44 24 48 03 00 00 00 48 8d 44 24 60 48 89 44 24 50 48 c7 44 24 58 03 00 00 00 4c 8d 44 24 30 48 89 f1 48 89 fa e8 ?? ?? ?? ?? 89 c5 }
        // 22 instructions, picblockhash 0xd1ca4409d039b22f
        $b5 = { 56 48 83 ec 40 48 89 d6 48 89 4c 24 38 48 8b 0a 48 8b 42 08 48 8d 15 ?? ?? ?? ?? 41 b8 0d 00 00 00 ff 50 18 48 89 74 24 28 88 44 24 30 c6 44 24 31 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 15 ?? ?? ?? ?? 48 8d 4c 24 28 4c 8d 4c 24 38 41 b8 04 00 00 00 e8 ?? ?? ?? ?? 80 7c 24 31 00 0f b6 4c 24 30 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_71_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.71.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.71.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 33 instructions, picblockhash 0x59808fa20a4aa47f
        $b0 = { 41 56 56 57 53 48 81 ec 88 00 00 00 4c 89 c7 48 89 d6 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 44 24 20 48 8d 05 ?? ?? ?? ?? 48 89 44 24 28 48 89 4c 24 30 48 89 44 24 38 48 89 54 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 04 00 00 00 48 c7 44 24 78 00 00 00 00 48 8d 44 24 20 48 89 44 24 68 48 c7 44 24 70 03 00 00 00 4d 8b 70 48 48 8d 54 24 58 48 89 f1 41 ff d6 48 89 44 24 50 48 85 c0 74 ?? }
        // 23 instructions, picblockhash 0xa413f31d8b0770ac
        $b1 = { 55 48 81 ec 80 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 f8 fe ff ff ff c6 45 ec 00 c7 45 e8 00 00 00 00 48 8d 45 e8 48 89 45 d8 48 c7 45 e0 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 01 00 00 00 48 8d 45 f0 48 89 45 b8 0f 57 c0 0f 11 45 c0 48 8d 15 ?? ?? ?? ?? 48 8d 4d d8 4c 8d 45 a8 e8 ?? ?? ?? ?? 48 8b 4d e0 84 c0 74 ?? }
        // 23 instructions, picblockhash 0xadd37e84cf2dd7f4
        $b2 = { 48 89 45 d8 48 89 4d e0 48 8d 45 d8 48 89 45 e8 48 8d 05 ?? ?? ?? ?? 48 89 45 f0 48 8d 45 08 48 89 45 f8 48 c7 45 00 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 02 00 00 00 48 8d 45 e8 48 89 45 b8 48 c7 45 c0 01 00 00 00 48 c7 45 c8 00 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 4d f8 4c 8d 45 a8 e8 ?? ?? ?? ?? 48 8b 4d 00 84 c0 74 ?? }
        // 21 instructions, picblockhash 0xc56d8b0801cfd5b3
        $b3 = { 4c 8b 6a 38 4c 8b 72 58 4f 8d 14 18 4c 89 54 24 28 48 8b 4a 20 4c 8b 62 08 4c 8b 52 18 4c 89 df 4c 29 d7 48 89 7c 24 38 4d 01 c2 4c 89 54 24 40 4d 8d 53 ff 4c 89 54 24 50 4d 89 c2 4d 29 e2 4c 89 54 24 48 4a 8d 2c 06 4d 89 ef 4d 89 c2 e9 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x18446d3aab8d518a
        $b4 = { 56 57 48 83 ec 28 48 89 d7 48 89 ce 0f b6 09 8d 41 fa 0f b6 d0 4c 8d 42 01 31 c0 80 fa 04 4c 0f 43 c0 0f b6 17 44 8d 4a fa 45 0f b6 d1 4d 8d 5a 01 41 80 fa 04 4c 0f 43 d8 4d 39 d8 75 ?? }
        // 19 instructions, picblockhash 0x73215acd923af592
        $b5 = { 48 83 ec 68 c6 44 24 2c 00 c7 44 24 28 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 38 48 c7 44 24 40 01 00 00 00 48 8d 44 24 20 48 89 44 24 48 0f 57 c0 0f 11 44 24 50 48 8d 4c 24 28 48 8d 54 24 38 e8 ?? ?? ?? ?? 48 89 44 24 30 48 8d 4c 24 30 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
    condition:
        3 of them
}

rule rustc_std_1_72_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.72.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.72.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 35 instructions, picblockhash 0x33d82c9c6f9a7f19
        $b0 = { 55 41 56 56 57 53 48 81 ec a0 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 18 fe ff ff ff 4c 89 c7 48 89 d6 48 89 cb 48 8b 01 48 8b 49 08 48 8b 53 10 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 89 4d e0 48 89 45 e8 48 89 55 f0 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 04 00 00 00 48 c7 45 c0 00 00 00 00 48 8d 45 d0 48 89 45 b0 48 c7 45 b8 03 00 00 00 4d 8b 70 48 48 8d 55 a0 48 89 f1 41 ff d6 48 85 c0 74 ?? }
        // 31 instructions, picblockhash 0x9f33722a301e9f1b
        $b1 = { 41 0f b7 14 0e 66 0f 6e ea 41 0f b7 54 0e 02 66 0f 6e f2 66 0f db ea 66 0f db f2 66 0f 60 e8 66 0f 61 e8 0f 57 ff f3 0f 10 fd 66 0f 60 f0 66 0f 61 f0 45 0f 57 c0 f3 44 0f 10 c6 66 44 0f 6f cc 66 44 0f f3 cf 66 0f 73 d5 20 66 0f 6f fc 66 0f f3 fd f2 41 0f 10 f9 66 0f 56 df 66 0f 6f ec 66 41 0f f3 e8 66 0f 73 d6 20 66 0f 6f fc 66 0f f3 fe f2 0f 10 fd 66 0f 56 cf 48 83 c1 04 48 39 c8 0f 85 ?? ?? ?? ?? }
        // 31 instructions, picblockhash 0x52c5be985ef08c36
        $b2 = { 48 8b 5a 38 4c 8b 72 58 4b 8d 3c 08 48 8b 6a 20 4c 8b 62 08 4c 8b 7a 18 4d 89 ca 4d 29 fa 4c 89 54 24 50 4d 89 cd 49 83 c5 ff 41 0f 92 c2 48 89 7c 24 30 4c 89 6c 24 60 49 01 fd 4c 89 ef 4c 89 6c 24 38 4d 39 dd 40 0f 93 c7 4d 01 c7 4c 89 7c 24 58 44 08 d7 40 88 7c 24 2f 4d 89 c2 4d 29 e2 49 ff c2 4c 89 54 24 48 4a 8d 3c 06 49 89 df 4d 89 c2 48 89 6c 24 40 }
        // 31 instructions, picblockhash 0x49c8bdee4c5147c5
        $b3 = { 45 0f b7 04 0e 66 41 0f 6e e8 45 0f b7 44 0e 02 66 41 0f 6e f0 66 0f db ea 66 0f db f2 66 0f 60 e8 66 0f 61 e8 0f 57 ff f3 0f 10 fd 66 0f 60 f0 66 0f 61 f0 45 0f 57 c0 f3 44 0f 10 c6 66 44 0f 6f cc 66 44 0f f3 cf 66 0f 73 d5 20 66 0f 6f fc 66 0f f3 fd f2 41 0f 10 f9 66 0f 56 df 66 0f 6f ec 66 41 0f f3 e8 66 0f 73 d6 20 66 0f 6f fc 66 0f f3 fe f2 0f 10 fd 66 0f 56 cf 48 83 c1 04 48 39 ca 0f 85 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x2b5f646d855a5019
        $b4 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 83 ec 68 48 8d 6c 24 60 48 c7 45 00 fe ff ff ff 49 89 c8 4c 8d 79 19 31 c0 48 89 45 f8 48 8d 75 c8 4c 8d 2d ?? ?? ?? ?? 4c 8d 25 ?? ?? ?? ?? 48 89 4d f0 eb ?? }
        // 17 instructions, picblockhash 0x4cb2d64904adde60
        $b5 = { 44 0f b6 ac 24 d0 00 00 00 48 8b b4 24 c0 00 00 00 48 8b 78 18 48 8b 18 4c 8b 70 10 49 89 d7 4c 89 74 24 50 4d 29 f7 4c 89 7c 24 48 4c 8b 60 30 4c 8d 34 12 4c 89 74 24 40 48 8d 6a ff 41 be 01 00 00 00 48 89 5c 24 30 49 29 de 4c 89 74 24 38 }
    condition:
        3 of them
}

rule rustc_std_1_73_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.73.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.73.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 28 instructions, picblockhash 0xb60ee5955b2e13aa
        $b0 = { 48 01 c2 48 89 84 24 a0 00 00 00 48 89 94 24 a8 00 00 00 48 8d 84 24 c0 00 00 00 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 44 24 2c 48 89 44 24 50 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 8d 84 24 a0 00 00 00 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 8d 44 24 30 48 89 44 24 70 48 8d 05 ?? ?? ?? ?? 48 89 44 24 78 48 8d 8c 24 90 00 00 00 48 89 8c 24 80 00 00 00 48 89 84 24 88 00 00 00 48 c7 44 24 20 05 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d bc 24 c8 00 00 00 4c 8d 4c 24 40 41 b8 05 00 00 00 e9 ?? ?? ?? ?? }
        // 27 instructions, picblockhash 0xb9d2b0aec8331fa4
        $b1 = { 56 57 48 81 ec 98 00 00 00 48 8b b4 24 d0 00 00 00 48 89 4c 24 28 48 89 54 24 30 4c 89 44 24 38 4c 89 4c 24 40 48 8d 44 24 28 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 44 24 38 48 89 44 24 58 48 8d 05 ?? ?? ?? ?? 48 89 44 24 60 48 c7 44 24 20 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 7c 24 68 4c 8d 4c 24 48 41 b8 02 00 00 00 48 89 f9 e8 ?? ?? ?? ?? 48 89 f9 48 89 f2 e8 ?? ?? ?? ?? 0f 0b }
        // 24 instructions, picblockhash 0x6585c51ad8611918
        $b2 = { 56 57 48 81 ec 88 00 00 00 4c 89 c6 48 89 4c 24 28 48 89 54 24 30 48 8d 44 24 30 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 8d 4c 24 28 48 89 4c 24 48 48 89 44 24 50 48 c7 44 24 20 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 7c 24 58 4c 8d 4c 24 38 41 b8 02 00 00 00 48 89 f9 e8 ?? ?? ?? ?? 48 89 f9 48 89 f2 e8 ?? ?? ?? ?? 0f 0b }
        // 24 instructions, picblockhash 0x5d1922a04898e3d8
        $b3 = { 56 57 48 81 ec 88 00 00 00 4c 89 c6 48 89 4c 24 28 48 89 54 24 30 48 8d 44 24 28 48 89 44 24 38 48 8d 05 ?? ?? ?? ?? 48 89 44 24 40 48 8d 4c 24 30 48 89 4c 24 48 48 89 44 24 50 48 c7 44 24 20 02 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 7c 24 58 4c 8d 4c 24 38 41 b8 02 00 00 00 48 89 f9 e8 ?? ?? ?? ?? 48 89 f9 48 89 f2 e8 ?? ?? ?? ?? 0f 0b }
        // 24 instructions, picblockhash 0xbd9d20b0dc673961
        $b4 = { 49 8b 46 10 48 8d 48 10 48 89 44 24 20 48 83 c0 14 48 8d 15 ?? ?? ?? ?? 48 89 54 24 28 48 89 4c 24 30 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 38 48 89 44 24 40 48 89 4c 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 58 48 c7 44 24 60 03 00 00 00 48 c7 44 24 78 00 00 00 00 48 8d 44 24 20 48 89 44 24 68 48 c7 44 24 70 03 00 00 00 4c 8d 44 24 58 48 89 f9 48 89 da e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x8fdf87b2da60cd1a
        $b5 = { 48 8d 84 24 b0 00 00 00 48 89 44 24 40 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 8d 8c 24 b8 00 00 00 48 89 4c 24 50 48 89 44 24 58 48 8d 44 24 30 48 89 44 24 60 48 8d 05 ?? ?? ?? ?? 48 89 44 24 68 48 8d 8c 24 90 00 00 00 48 89 4c 24 70 48 89 44 24 78 48 c7 44 24 20 04 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d bc 24 c8 00 00 00 4c 8d 4c 24 40 41 b8 04 00 00 00 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_74_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.74.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.74.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 17 instructions, picblockhash 0xa593e43a9c5631b5
        $b0 = { c6 45 f4 00 c7 45 f0 00 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 c7 45 b8 01 00 00 00 48 8d 45 f8 48 89 45 c0 0f 57 c0 0f 11 45 c8 48 8d 4d f0 48 8d 55 b0 e8 ?? ?? ?? ?? 48 89 c1 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 0f 0b }
        // 17 instructions, picblockhash 0x5496c873802d7766
        $b1 = { 0f b6 41 3a 0f b6 51 38 44 0f b6 41 39 48 89 74 24 20 48 89 7c 24 28 44 88 64 24 30 0f 28 44 24 70 0f 28 8c 24 80 00 00 00 0f 11 44 24 31 0f 11 4c 24 41 48 8b 8c 24 8f 00 00 00 48 89 4c 24 50 88 44 24 5a 88 54 24 58 44 88 44 24 59 80 fa 02 0f 85 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0x66beaa5038a2ed31
        $b2 = { 48 89 54 24 10 55 48 83 ec 20 48 8d 6a 50 0f 10 45 d0 0f 10 4d e0 0f 11 0d ?? ?? ?? ?? 0f 11 05 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 90 48 83 c4 20 5d c3 }
        // 14 instructions, picblockhash 0xfa8401ef3e660ceb
        $b3 = { 41 57 41 56 41 55 41 54 56 57 55 53 48 81 ec b8 00 00 00 48 8b 31 48 8b 79 08 44 0f b6 61 10 49 83 fc 06 74 ?? }
        // 13 instructions, picblockhash 0x7646d81c738accfa
        $b4 = { 55 56 48 81 ec 88 00 00 00 48 8d ac 24 80 00 00 00 48 c7 45 00 fe ff ff ff 48 89 ce 48 89 4d e8 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 0f b6 80 30 00 00 00 83 f8 01 74 ?? }
        // 11 instructions, picblockhash 0x5f11c946e3b4e881
        $b5 = { 4c 8b 06 48 c7 45 e0 01 00 00 00 0f 57 c0 0f 11 45 e8 48 8d 15 ?? ?? ?? ?? 48 8d 4d e0 e8 ?? ?? ?? ?? 48 8b 45 f0 48 89 47 10 0f 10 45 e0 0f 11 07 }
    condition:
        3 of them
}

rule rustc_std_1_75_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.75.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.75.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 22 instructions, picblockhash 0xab76e43f374e7c84
        $b0 = { 4c 89 b4 24 b8 00 00 00 48 8d 44 24 40 48 89 44 24 48 48 8d 05 ?? ?? ?? ?? 48 89 44 24 50 48 8d 4c 24 3c 48 89 4c 24 58 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 60 48 8d 8c 24 b8 00 00 00 48 89 4c 24 68 48 89 44 24 70 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 c7 84 24 88 00 00 00 03 00 00 00 48 c7 84 24 a0 00 00 00 00 00 00 00 4c 89 bc 24 90 00 00 00 48 c7 84 24 98 00 00 00 03 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 8c 24 80 00 00 00 e8 ?? ?? ?? ?? 0f 0b }
        // 13 instructions, picblockhash 0xab376615939e089b
        $b1 = { 48 ff c8 8b 0d ?? ?? ?? ?? 65 48 8b 14 25 58 00 00 00 48 8b 34 ca 48 89 86 18 00 00 00 48 8b 96 08 00 00 00 48 c1 e0 04 48 8b 0c 02 48 8b 44 02 08 48 c7 86 00 00 00 00 00 00 00 00 ff d0 48 83 be 00 00 00 00 00 74 ?? }
        // 13 instructions, picblockhash 0x6cc60b84cb390e1a
        $b2 = { 4c 8b 06 48 c7 45 d0 01 00 00 00 0f 57 c0 0f 11 45 d8 48 8d 15 ?? ?? ?? ?? 48 8d 4d d0 e8 ?? ?? ?? ?? 48 8d 46 08 48 8b 4d e0 48 89 48 10 0f 10 45 d0 0f 11 00 48 8b 38 }
        // 11 instructions, picblockhash 0x09ccfbb12ac4a95a
        $b3 = { 55 56 57 48 83 ec 70 48 8d 6c 24 70 0f 29 75 f0 48 c7 45 e8 fe ff ff ff 48 89 ce 48 8b 79 08 48 85 ff 75 ?? }
        // 9 instructions, picblockhash 0x5e9a5bb5b7207705
        $b4 = { 48 89 38 0f 11 70 08 48 8d 15 ?? ?? ?? ?? 0f 28 75 f0 48 83 c4 70 5f 5e 5d c3 }
        // 9 instructions, picblockhash 0xe976f6bcab706c8f
        $b5 = { 48 89 54 24 10 55 56 53 48 83 ec 20 48 8d 6a 50 48 8b 45 f0 80 78 18 02 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_77_2_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.77.2 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.77.2"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 30 instructions, picblockhash 0x92f7ee66b1e06917
        $b0 = { 4d 89 e7 8b 84 24 14 02 00 00 8b 8c 24 18 02 00 00 48 ff c9 48 39 c8 48 0f 42 c8 0f 29 b4 24 b0 01 00 00 0f 29 b4 24 a0 01 00 00 0f 29 b4 24 90 01 00 00 0f 29 b4 24 80 01 00 00 0f 29 b4 24 70 01 00 00 0f 29 b4 24 60 01 00 00 0f 29 b4 24 50 01 00 00 0f 29 b4 24 40 01 00 00 0f 29 b4 24 30 01 00 00 0f 29 b4 24 20 01 00 00 0f 29 b4 24 10 01 00 00 0f 29 b4 24 00 01 00 00 0f 29 b4 24 f0 00 00 00 0f 29 b4 24 e0 00 00 00 0f 29 b4 24 d0 00 00 00 0f 29 b4 24 c0 00 00 00 4c 8d 94 24 1c 02 00 00 49 8d 04 4a 41 be 00 01 00 00 45 31 db 4d 89 e8 45 31 ed 66 45 85 db 74 ?? }
        // 15 instructions, picblockhash 0xc4017980fab8e6ef
        $b1 = { 8d 90 00 36 65 c4 48 83 f9 02 0f 43 d0 89 d0 c1 e8 09 48 69 c0 83 4b 04 00 48 c1 e8 27 49 01 c0 69 c0 00 ca 9a 3b 29 c2 48 8b 03 8b 4b 08 49 89 f9 49 29 c1 72 ?? }
        // 10 instructions, picblockhash 0xe4765cc40a5617b1
        $b2 = { 48 8b 4b 08 4c 01 e1 48 89 ea 4d 89 e8 e8 ?? ?? ?? ?? 4d 01 ec 4c 89 63 10 49 83 c6 10 4c 39 f6 74 ?? }
        // 8 instructions, picblockhash 0xcb624e6e8514152d
        $b3 = { 56 57 48 83 ec 28 48 89 d6 89 cf 48 8b 0d ?? ?? ?? ?? 48 85 c9 75 ?? }
        // 8 instructions, picblockhash 0x6418f1aec3eead57
        $b4 = { 4c 8b 7e 10 49 c1 e6 04 4d 01 fe 4c 8b 26 45 31 ed 48 8d 7c 24 28 31 db 0f 1f 40 00 }
        // 7 instructions, picblockhash 0x00940572307cba46
        $b5 = { 48 83 ec 28 44 0f b6 41 38 0f b6 51 3a 84 d2 0f 95 c0 41 80 f8 01 77 ?? }
    condition:
        3 of them
}

rule rustc_std_1_78_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.78.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.78.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 33 instructions, picblockhash 0x479fa78edbdaeeeb
        $b0 = { 41 0f 10 47 40 0f 29 84 24 a0 00 00 00 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 41 0f 10 5f 30 0f 29 9c 24 90 00 00 00 0f 29 94 24 80 00 00 00 0f 29 4c 24 70 0f 29 44 24 60 48 8b 03 48 8d 4c 24 60 48 89 8c 24 e8 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 8c 24 f0 00 00 00 48 c7 44 24 28 02 00 00 00 48 c7 44 24 38 02 00 00 00 48 c7 44 24 48 00 00 00 00 48 b9 20 00 00 00 04 00 00 00 48 89 4c 24 50 c6 44 24 58 03 48 8d 0d ?? ?? ?? ?? 48 89 8c 24 b8 00 00 00 48 c7 84 24 c0 00 00 00 01 00 00 00 48 8d 4c 24 28 48 89 8c 24 d8 00 00 00 48 c7 84 24 e0 00 00 00 01 00 00 00 48 8d 8c 24 e8 00 00 00 48 89 8c 24 c8 00 00 00 48 c7 84 24 d0 00 00 00 01 00 00 00 48 8b 48 20 48 8b 50 28 4c 8d 84 24 b8 00 00 00 }
        // 26 instructions, picblockhash 0x5053eee3e519bd8f
        $b1 = { 41 0f 10 47 40 0f 29 84 24 a0 00 00 00 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 41 0f 10 5f 30 0f 29 9c 24 90 00 00 00 0f 29 94 24 80 00 00 00 0f 29 4c 24 70 0f 29 44 24 60 48 8b 03 48 8d 4c 24 60 48 89 8c 24 b8 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 8c 24 c0 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 28 48 c7 44 24 30 01 00 00 00 48 c7 44 24 48 00 00 00 00 48 8d 8c 24 b8 00 00 00 48 89 4c 24 38 48 c7 44 24 40 01 00 00 00 48 8b 48 20 48 8b 50 28 4c 8d 44 24 28 e9 ?? ?? ?? ?? }
        // 25 instructions, picblockhash 0xc8b8e08f86a0f5cd
        $b2 = { 48 8d 4b 18 48 89 8c 24 b8 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 8c 24 c0 00 00 00 48 c7 44 24 60 02 00 00 00 48 c7 44 24 70 00 00 00 00 48 c7 44 24 78 04 00 00 00 48 c7 84 24 80 00 00 00 00 00 00 00 48 c7 84 24 88 00 00 00 20 00 00 00 c6 84 24 90 00 00 00 03 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 28 48 c7 44 24 30 02 00 00 00 4c 8d 64 24 60 4c 89 64 24 48 48 c7 44 24 50 01 00 00 00 4c 8d ac 24 b8 00 00 00 4c 89 6c 24 38 48 c7 44 24 40 01 00 00 00 48 8b 48 20 48 8b 50 28 4c 8d 44 24 28 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0xad7bd9c533c64e02
        $b3 = { 4d 39 d8 4d 0f 47 c8 4c 89 8c 24 d8 00 00 00 48 8d 84 24 d8 00 00 00 48 89 44 24 78 48 8d 05 ?? ?? ?? ?? 48 89 84 24 80 00 00 00 48 8d 44 24 38 48 89 84 24 88 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 84 24 90 00 00 00 48 8d 8c 24 c8 00 00 00 48 89 8c 24 98 00 00 00 48 89 84 24 a0 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 44 24 48 48 c7 44 24 50 03 00 00 00 48 c7 44 24 68 00 00 00 00 48 8d 44 24 78 48 89 44 24 58 48 c7 44 24 60 03 00 00 00 48 8d 4c 24 48 e8 ?? ?? ?? ?? }
        // 23 instructions, picblockhash 0xa1376c8797310c8a
        $b4 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 98 04 00 00 48 8d ac 24 80 00 00 00 48 c7 85 10 04 00 00 fe ff ff ff 48 89 8d f0 03 00 00 48 c7 85 f8 03 00 00 00 00 00 00 48 c7 85 00 04 00 00 02 00 00 00 48 c7 85 08 04 00 00 00 00 00 00 41 b8 00 02 00 00 b8 02 00 00 00 48 89 85 e8 03 00 00 31 f6 31 ff 31 db 49 81 f8 01 02 00 00 73 ?? }
        // 21 instructions, picblockhash 0x2154bc8dc840388c
        $b5 = { c6 44 24 2f 01 0f 10 43 20 0f 29 44 24 30 48 8d 4c 24 2f 48 89 4c 24 40 8b 4b 30 44 0f b6 4b 38 89 84 24 84 00 00 00 89 8c 24 80 00 00 00 44 88 8c 24 88 00 00 00 0f 10 03 0f 29 44 24 50 0f 10 43 10 0f 29 44 24 60 48 8d 4c 24 30 48 89 4c 24 70 48 8d 05 ?? ?? ?? ?? 48 89 44 24 78 e8 ?? ?? ?? ?? 84 c0 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_79_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.79.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.79.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 23 instructions, picblockhash 0xd63d9e74949e9b74
        $b0 = { 4d 39 d8 4d 0f 47 c8 4c 89 4d c0 48 8d 45 c0 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 45 e8 48 8d 45 60 48 89 45 f0 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 8d 4d d0 48 89 4d 00 48 89 45 08 48 8d 05 ?? ?? ?? ?? 48 89 45 30 48 c7 45 38 03 00 00 00 48 c7 45 50 00 00 00 00 48 8d 45 e0 48 89 45 40 48 c7 45 48 03 00 00 00 48 8d 4d 30 e8 ?? ?? ?? ?? }
        // 17 instructions, picblockhash 0x24bec1039f25c993
        $b1 = { 55 41 56 56 57 53 48 83 ec 30 48 8d 6c 24 30 48 89 cf 48 8b 72 20 48 8b 42 28 48 8b 40 20 48 89 f1 ba 27 00 00 00 49 89 c6 ff d0 84 c0 74 ?? }
        // 16 instructions, picblockhash 0xd1fa13c41d7afa21
        $b2 = { 55 48 83 ec 60 48 8d 6c 24 60 48 89 4d f0 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 c0 48 c7 45 c8 01 00 00 00 48 c7 45 e0 00 00 00 00 48 8d 45 f0 48 89 45 d0 48 c7 45 d8 01 00 00 00 48 8d 4d c0 e8 ?? ?? ?? ?? cc }
        // 15 instructions, picblockhash 0x87c95bc9f024f0a0
        $b3 = { 48 85 db 48 8d 15 ?? ?? ?? ?? 41 be 01 00 00 00 4c 0f 48 f2 48 c1 eb 3f 04 fe 0f b6 c0 3c 03 ba 03 00 00 00 0f 42 d0 0f b6 c2 48 8d 15 ?? ?? ?? ?? 48 63 04 82 48 01 d0 ff e0 }
        // 15 instructions, picblockhash 0x23c1f497e92e8fdf
        $b4 = { 4c 89 f1 48 89 fa e8 ?? ?? ?? ?? 48 89 d9 0f b6 45 a8 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 0f 29 45 e0 0f 29 4d f0 0f 29 55 00 49 8b 57 2f 48 89 55 0f 48 2b 4d a0 0f 82 ?? ?? ?? ?? }
        // 15 instructions, picblockhash 0x3f122829d212f6e0
        $b5 = { 48 8d 4d a0 48 89 fa e8 ?? ?? ?? ?? 4c 89 f3 0f b6 45 a8 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 0f 29 45 e0 0f 29 4d f0 0f 29 55 00 49 8b 4f 2f 48 89 4d 0f 48 2b 5d a0 0f 82 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_80_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.80.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.80.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 21 instructions, picblockhash 0x6b0f3a81c17d9e08
        $b0 = { 4c 89 45 c0 48 8d 45 c0 48 89 45 e0 48 8d 05 ?? ?? ?? ?? 48 89 45 e8 48 8d 45 60 48 89 45 f0 48 8d 05 ?? ?? ?? ?? 48 89 45 f8 48 8d 4d d0 48 89 4d 00 48 89 45 08 48 8d 05 ?? ?? ?? ?? 48 89 45 30 48 c7 45 38 03 00 00 00 48 c7 45 50 00 00 00 00 48 8d 45 e0 48 89 45 40 48 c7 45 48 03 00 00 00 48 8d 4d 30 e8 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0x98938f03e33ba9c4
        $b1 = { 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 8d 88 68 00 00 00 48 8d 15 ?? ?? ?? ?? e8 ?? ?? ?? ?? 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 c6 80 70 00 00 00 01 }
        // 9 instructions, picblockhash 0x7d28653c398d6c1d
        $b2 = { 0f b6 50 03 41 83 e0 07 41 c1 e0 12 41 c1 e2 06 83 e2 3f 44 09 d2 44 09 c2 81 fa 00 00 11 00 74 ?? }
        // 9 instructions, picblockhash 0xd320363eed89614b
        $b3 = { 0f b6 49 03 41 83 e0 07 41 c1 e0 12 41 c1 e1 06 83 e1 3f 44 09 c9 44 09 c1 81 f9 00 00 11 00 74 ?? }
        // 8 instructions, picblockhash 0x3e08273215b5d9e1
        $b4 = { c7 45 38 00 00 00 00 c6 45 3c 00 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 0f b6 80 70 00 00 00 85 c0 74 ?? }
        // 7 instructions, picblockhash 0xb6a4db9c6171f836
        $b5 = { 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 34 c1 48 8d 8e 68 00 00 00 48 8d 15 ?? ?? ?? ?? e8 ?? ?? ?? ?? c6 86 70 00 00 00 01 }
    condition:
        3 of them
}

rule rustc_std_1_81_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.81.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.81.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 27 instructions, picblockhash 0x5478c01b9f6afb82
        $b0 = { 0f b6 05 ?? ?? ?? ?? 48 8b 07 48 8b 4f 08 48 8b 57 10 48 89 45 d8 48 8d 05 ?? ?? ?? ?? 48 89 45 e0 48 89 4d e8 48 8d 0d ?? ?? ?? ?? 48 89 4d f0 48 89 55 f8 48 89 45 00 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 c7 45 b0 04 00 00 00 48 c7 45 c8 00 00 00 00 48 8d 45 d8 48 89 45 b8 48 c7 45 c0 03 00 00 00 4d 8b 70 48 48 8d 5d a8 48 89 f1 48 89 da 41 ff d6 48 89 45 08 48 85 c0 74 ?? }
        // 21 instructions, picblockhash 0xa7c96f93968c11ce
        $b1 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 78 02 00 00 48 8d ac 24 80 00 00 00 48 89 d6 49 89 cc 48 8d 4d a0 41 b8 00 02 00 00 31 d2 e8 ?? ?? ?? ?? 49 8b 4c 24 18 48 89 c8 48 89 8d b8 01 00 00 48 85 c9 0f 84 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x9dc86143aa3be8f7
        $b2 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 83 ec 68 48 8d 6c 24 60 48 c7 45 00 fe ff ff ff 48 89 ce 4c 8d 35 ?? ?? ?? ?? 41 bf 02 00 00 00 41 bc 03 00 00 00 48 8d 3d ?? ?? ?? ?? 48 8d 5d c8 4c 8b 2d ?? ?? ?? ?? 8b 05 ?? ?? ?? ?? eb ?? }
        // 19 instructions, picblockhash 0x0600ef9f2afc9bec
        $b3 = { 48 89 54 24 10 55 41 56 56 57 53 48 83 ec 20 48 8d aa 80 00 00 00 48 8d 0d ?? ?? ?? ?? 8b 55 14 e8 ?? ?? ?? ?? 90 48 83 c4 20 5b 5f 5e 41 5e 5d c3 }
        // 17 instructions, picblockhash 0x105af5e91fe6da99
        $b4 = { 48 89 ce 48 8d 48 01 48 8d 14 00 48 39 ca 48 0f 47 ca 31 d2 49 89 c8 49 c1 e8 3a 0f 94 c2 48 83 f9 05 bf 04 00 00 00 48 0f 43 f9 49 89 f8 49 c1 e0 05 c1 e2 03 48 85 c0 74 ?? }
        // 17 instructions, picblockhash 0x737861dc5f204b9e
        $b5 = { c6 45 08 01 48 8d 45 08 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 b0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 c7 45 e0 01 00 00 00 48 c7 45 f8 00 00 00 00 48 89 5d e8 48 c7 45 f0 01 00 00 00 48 8d 55 d8 48 89 f1 41 ff d6 48 89 45 d8 48 85 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_82_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.82.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.82.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 43 instructions, picblockhash 0x98f5519450dfbfb6
        $b0 = { 55 48 83 ec 20 48 8d 6c 24 20 89 c8 c1 e0 0b 31 d2 81 f9 3b 19 01 00 41 b8 11 00 00 00 4c 0f 42 c2 4d 8d 48 09 48 8d 15 ?? ?? ?? ?? 46 8b 54 82 24 41 c1 e2 0b 41 39 c2 4d 0f 47 c8 4d 8d 41 04 46 8b 54 8a 10 41 c1 e2 0b 41 39 c2 4d 0f 47 c1 4d 8d 48 02 46 8b 54 82 08 41 c1 e2 0b 41 39 c2 4d 0f 47 c8 4d 8d 41 01 46 8b 54 8a 04 41 c1 e2 0b 41 39 c2 4d 0f 47 c1 4d 8d 50 01 46 8b 4c 82 04 41 c1 e1 0b 41 39 c1 4d 0f 47 d0 46 8b 04 92 41 c1 e0 0b 45 31 c9 41 39 c0 41 0f 94 c1 4d 11 d1 49 83 f9 22 0f 87 ?? ?? ?? ?? }
        // 43 instructions, picblockhash 0x16a680c6fc70ed74
        $b1 = { 55 48 83 ec 20 48 8d 6c 24 20 45 31 c0 81 f9 ab 0e 01 00 41 0f 93 c0 89 c8 c1 e0 0b 41 c1 e0 04 4d 8d 48 08 48 8d 15 ?? ?? ?? ?? 46 8b 54 82 20 41 c1 e2 0b 41 39 c2 4d 0f 47 c8 4d 8d 41 04 46 8b 54 8a 10 41 c1 e2 0b 41 39 c2 4d 0f 47 c1 4d 8d 48 02 46 8b 54 82 08 41 c1 e2 0b 41 39 c2 4d 0f 47 c8 4d 8d 41 01 46 8b 54 8a 04 41 c1 e2 0b 41 39 c2 4d 0f 47 c1 4d 8d 50 01 46 8b 4c 82 04 41 c1 e1 0b 41 39 c1 4d 0f 47 d0 46 8b 04 92 41 c1 e0 0b 45 31 c9 41 39 c0 41 0f 94 c1 4d 11 d1 49 83 f9 20 0f 87 ?? ?? ?? ?? }
        // 28 instructions, picblockhash 0x4ae8ad0147754f8f
        $b2 = { 0f b6 05 ?? ?? ?? ?? 48 8b 07 48 8b 4f 08 48 8b 57 10 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 89 4d e0 48 8d 0d ?? ?? ?? ?? 48 89 4d e8 48 89 55 f0 48 89 45 f8 48 8d 05 ?? ?? ?? ?? 48 89 45 a0 48 c7 45 a8 04 00 00 00 48 c7 45 c0 00 00 00 00 48 8d 45 d0 48 89 45 b0 48 c7 45 b8 03 00 00 00 4d 8b 70 48 48 8d 5d a0 48 89 f1 48 89 da 41 ff d6 89 c1 83 e1 03 83 f9 01 75 ?? }
        // 19 instructions, picblockhash 0x8c9d9fe81de0c8b7
        $b3 = { 48 89 54 24 10 55 41 56 56 57 53 48 83 ec 20 48 8d aa 80 00 00 00 48 8d 0d ?? ?? ?? ?? 8b 55 04 e8 ?? ?? ?? ?? 90 48 83 c4 20 5b 5f 5e 41 5e 5d c3 }
        // 18 instructions, picblockhash 0x56d68c0629770a65
        $b4 = { c6 45 27 01 48 8d 45 27 48 89 45 a0 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 d0 48 c7 45 d8 01 00 00 00 48 c7 45 f0 00 00 00 00 48 89 5d e0 48 c7 45 e8 01 00 00 00 48 8d 55 d0 48 89 f1 41 ff d6 89 c1 83 e1 03 83 f9 01 0f 85 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0xb963e8d69650bbf5
        $b5 = { c6 45 27 00 48 8d 45 27 48 89 45 a0 48 8d 05 ?? ?? ?? ?? 48 89 45 a8 48 8d 05 ?? ?? ?? ?? 48 89 45 d0 48 c7 45 d8 01 00 00 00 48 c7 45 f0 00 00 00 00 48 89 5d e0 48 c7 45 e8 01 00 00 00 48 8d 55 d0 48 89 f1 41 ff d6 89 c1 83 e1 03 83 f9 01 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_83_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.83.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.83.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 15 instructions, picblockhash 0x835cafc9e3f14d93
        $b0 = { 55 56 57 53 48 83 ec 38 48 8d 6c 24 30 48 c7 45 00 fe ff ff ff 89 d7 48 89 cb 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 8b b0 70 00 00 00 48 83 fe 02 76 ?? }
        // 15 instructions, picblockhash 0x81d8f8005520cee1
        $b1 = { 55 41 57 41 56 56 57 53 48 83 ec 38 48 8d 6c 24 30 48 c7 45 00 fe ff ff ff 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 8b b0 70 00 00 00 48 83 fe 02 76 ?? }
        // 11 instructions, picblockhash 0x7c022347f6466544
        $b2 = { 55 56 48 83 ec 68 48 8d 6c 24 60 48 c7 45 00 fe ff ff ff 8b 05 ?? ?? ?? ?? 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 8b b0 70 00 00 00 48 83 fe 02 0f 86 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0xaf8091c0d19b1972
        $b3 = { c6 45 10 01 48 8d 45 10 48 89 45 b0 48 8d 05 ?? ?? ?? ?? 48 89 44 24 20 48 8d 0d ?? ?? ?? ?? 4c 8d 0d ?? ?? ?? ?? 4c 8d 45 b0 31 d2 e8 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x0e4a7b2ffc98c3d1
        $b4 = { 48 8d 14 28 48 83 c2 b0 41 b8 14 00 00 00 49 29 c0 4c 89 44 24 28 48 89 54 24 20 41 b8 01 00 00 00 b2 01 45 31 c9 }
        // 8 instructions, picblockhash 0xf1b63d8b30af6dda
        $b5 = { 8b 0d ?? ?? ?? ?? 65 48 8b 14 25 58 00 00 00 48 8b 0c ca 48 c7 81 70 00 00 00 02 00 00 00 48 8d 48 f0 48 89 4d f8 f0 48 ff 48 f0 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_84_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.84.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.84.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 14 instructions, picblockhash 0xb960f6e5af62d203
        $b0 = { 4c 8d 5a 04 4d 8d 51 fc 4c 89 19 4c 89 51 08 0f b6 72 02 89 f7 83 cf 20 83 c7 9f 48 83 c7 0a 44 8d 5e d0 83 fe 3a 4c 0f 43 df 49 83 fb 0f 0f 87 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0xb3dafeca3493a404
        $b1 = { 48 8d 72 02 4d 8d 59 fe 48 89 31 4c 89 59 08 0f b6 3a 89 fb 83 cb 20 83 c3 9f 48 83 c3 0a 8d 77 d0 83 ff 3a 48 0f 43 f3 48 83 fe 0f 0f 87 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0x40523b3325ac0dac
        $b2 = { 48 8d 42 06 49 83 c1 fa 48 89 01 4c 89 49 08 0f b6 4a 04 41 89 c9 41 83 c9 20 41 83 c1 9f 49 83 c1 0a 8d 41 d0 83 f9 3a 49 0f 43 c1 48 83 f8 0f 0f 87 ?? ?? ?? ?? }
        // 12 instructions, picblockhash 0x0dc6e514c0958a44
        $b3 = { 55 41 56 56 57 53 48 81 ec b0 00 00 00 48 8d ac 24 80 00 00 00 4c 8b 49 08 4c 8b 41 20 b8 01 00 11 00 4d 29 c1 0f 82 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0x3ab3e174576f7c39
        $b4 = { 44 0f b6 00 45 89 c3 41 83 cb 20 41 83 c3 9f 49 83 c3 0a 45 8d 50 d0 41 83 f8 3a 4d 0f 43 d3 49 83 fa 10 0f 83 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0xf1833c83847593b9
        $b5 = { 0f b6 52 05 41 89 d1 41 83 c9 20 41 83 c1 9f 49 83 c1 0a 8d 4a d0 83 fa 3a 49 0f 43 c9 48 83 f9 0f 77 ?? }
    condition:
        3 of them
}

rule rustc_std_1_85_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.85.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.85.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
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

rule rustc_std_1_86_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.86.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.86.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 21 instructions, picblockhash 0xa82748e5f7b446cf
        $b0 = { 55 56 57 53 48 83 ec 58 48 8d 6c 24 50 48 89 cf 4c 8b 01 49 8d 40 01 4b 8d 0c 00 48 39 c8 48 0f 47 c8 48 89 d6 48 83 f9 05 bb 04 00 00 00 48 0f 43 d9 31 c9 ba 38 00 00 00 48 89 d8 48 f7 e2 70 ?? }
        // 19 instructions, picblockhash 0x01f6663951250ded
        $b1 = { 55 56 57 53 48 83 ec 58 48 8d 6c 24 50 48 89 cf 4c 8b 09 49 8d 49 01 4b 8d 04 09 48 39 c1 48 0f 46 c8 48 89 d6 48 83 f9 05 bb 04 00 00 00 48 0f 43 d9 31 c9 48 85 db 78 ?? }
        // 19 instructions, picblockhash 0xa977be1df5b89c59
        $b2 = { 55 56 57 53 48 83 ec 58 48 8d 6c 24 50 48 89 cf 48 8b 01 48 8d 48 01 4c 8d 04 00 4c 39 c1 4c 0f 47 c1 48 89 d6 49 83 f8 05 bb 04 00 00 00 49 0f 43 d8 31 c9 49 c1 e8 3b 75 ?? }
        // 18 instructions, picblockhash 0x737d96dfdebc30a7
        $b3 = { 55 56 57 53 48 83 ec 58 48 8d 6c 24 50 48 89 d6 48 89 cf 48 8b 01 48 8d 48 01 48 8d 14 00 48 39 d1 48 0f 47 d1 48 83 fa 09 bb 08 00 00 00 48 0f 43 da 48 85 db 78 ?? }
        // 15 instructions, picblockhash 0x803e203abca035e6
        $b4 = { 49 89 c4 49 39 c6 48 89 c1 49 0f 42 ce 4c 89 f3 48 29 cb 48 01 f1 4c 39 fb 49 0f 43 df 48 89 fa 49 89 d8 e8 ?? ?? ?? ?? 4a 8d 04 23 4d 39 e6 76 ?? }
        // 15 instructions, picblockhash 0x3d1176a8339f35d5
        $b5 = { 48 89 c6 49 39 c5 48 89 c1 49 0f 42 cd 4d 89 ee 49 29 ce 4c 01 e1 49 39 fe 4c 0f 43 f7 48 89 da 4d 89 f0 e8 ?? ?? ?? ?? 49 8d 04 36 49 39 f5 76 ?? }
    condition:
        3 of them
}

rule rustc_std_1_87_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.87.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.87.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 23 instructions, picblockhash 0x90a315cb3c995644
        $b0 = { 48 8d 4e 18 48 89 4d 28 48 8d 0d ?? ?? ?? ?? 48 89 4d 30 66 c7 45 d0 02 00 c7 45 e0 00 00 04 00 48 c7 45 f0 00 00 00 00 c7 45 f8 20 00 00 e8 48 8d 0d ?? ?? ?? ?? 48 89 4d 58 48 c7 45 60 02 00 00 00 4c 8d 65 d0 4c 89 65 78 48 c7 85 80 00 00 00 01 00 00 00 4c 8d 6d 28 4c 89 6d 68 48 c7 45 70 01 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 58 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 20 instructions, picblockhash 0x78bf0f610a0025ce
        $b1 = { 48 8b 06 48 8d 0d ?? ?? ?? ?? 48 89 4d 28 48 8d 15 ?? ?? ?? ?? 48 89 55 30 48 c7 45 38 00 00 00 00 66 c7 45 40 15 00 66 c7 45 d0 02 00 66 c7 45 e0 01 00 48 c7 45 e8 01 00 00 00 48 c7 45 f0 00 00 00 00 c7 45 f8 20 00 00 e8 48 89 4d 58 48 c7 45 60 01 00 00 00 48 8d 4d d0 48 89 4d 78 48 c7 85 80 00 00 00 01 00 00 00 48 8d 4d 28 48 89 4d 68 e9 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0x29bbd8cb4e951062
        $b2 = { 48 8b 06 48 8d 4d b8 48 89 4d 28 48 8d 0d ?? ?? ?? ?? 48 89 4d 30 48 c7 45 38 00 00 00 00 66 c7 45 40 12 00 66 c7 45 d0 02 00 66 c7 45 e0 01 00 48 c7 45 e8 01 00 00 00 48 c7 45 f0 00 00 00 00 c7 45 f8 20 00 00 e8 48 8d 0d ?? ?? ?? ?? 48 89 4d 58 48 c7 45 60 02 00 00 00 4c 89 65 78 48 c7 85 80 00 00 00 01 00 00 00 4c 89 6d 68 }
        // 15 instructions, picblockhash 0xd23f47bc7470f992
        $b3 = { 55 56 57 53 48 83 ec 58 48 8d 6c 24 50 48 89 d6 48 89 cf 48 8b 01 48 8d 0c 00 48 83 f9 09 bb 08 00 00 00 48 0f 43 d9 48 85 db 78 ?? }
        // 15 instructions, picblockhash 0x2f6fba0d97848c22
        $b4 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 83 ec 68 48 8d 6c 24 60 48 89 ce e8 ?? ?? ?? ?? 40 b7 01 3c 02 0f 84 ?? ?? ?? ?? }
        // 15 instructions, picblockhash 0xdbe9a8e18cec5ec2
        $b5 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 08 01 00 00 48 8d ac 24 80 00 00 00 48 8b 31 48 8b 79 08 48 89 55 b8 48 85 d2 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_88_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.88.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.88.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 45 instructions, picblockhash 0x29d1adaf86c42a76
        $b0 = { 55 48 89 e5 89 c8 c1 e0 0b 31 d2 81 f9 2f 18 01 00 41 b9 11 00 00 00 4c 0f 42 ca 4d 8d 51 08 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 20 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 04 47 8b 5c 90 10 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 02 47 8b 5c 88 08 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 ef 02 00 00 49 83 fa 20 77 ?? }
        // 45 instructions, picblockhash 0x37b06391fdd0d879
        $b1 = { 55 48 89 e5 89 c8 c1 e0 0b 31 d2 81 f9 30 1c 01 00 41 b9 12 00 00 00 4c 0f 42 ca 4d 8d 51 09 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 24 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 05 47 8b 5c 90 14 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 02 47 8b 5c 88 08 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 89 03 00 00 49 83 fa 23 77 ?? }
        // 40 instructions, picblockhash 0x1361551509ffc7e3
        $b2 = { 55 48 89 e5 89 c8 c1 e0 0b 31 d2 81 f9 80 07 01 00 41 b9 0b 00 00 00 4c 0f 42 ca 4d 8d 51 05 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 14 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 03 47 8b 5c 90 0c 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 01 47 8b 5c 88 04 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 47 8b 1c 88 41 c1 e3 0b 45 31 d2 41 39 c3 41 0f 94 c2 4d 11 ca 43 8b 04 90 c1 e8 15 41 b9 3f 01 00 00 49 83 fa 14 77 ?? }
        // 7 instructions, picblockhash 0x2f6af69241d6227d
        $b3 = { 0f b6 c1 c1 e0 03 48 8d 0d ?? ?? ?? ?? 48 8b 14 08 48 8d 0d ?? ?? ?? ?? 48 8b 04 08 eb ?? }
        // 6 instructions, picblockhash 0x844cad0f9138be24
        $b4 = { 55 48 89 e5 48 b8 e5 c0 2b 58 95 d7 bf db 48 ba 0d da e3 4a 61 cd f4 ad 5d c3 }
        // 6 instructions, picblockhash 0xb30058d89590978c
        $b5 = { 55 48 89 e5 48 b8 f6 91 9e 89 2a c3 9a 8f 48 ba 89 b2 ed e4 48 d6 63 a4 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_91_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.91.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.91.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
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
        // 21 instructions, picblockhash 0xf3b8b9a476dfef9b
        $b5 = { 48 8b 03 4c 8d 05 ?? ?? ?? ?? 4c 89 45 10 48 8d 0d ?? ?? ?? ?? 48 89 4d 18 48 c7 45 20 00 00 00 00 66 c7 45 28 12 00 48 8b 08 48 8b 50 08 4c 89 45 c0 48 c7 45 c8 01 00 00 00 48 8d 45 10 48 89 45 d0 48 c7 45 d8 02 00 00 00 48 8d 05 ?? ?? ?? ?? 48 89 45 e0 48 c7 45 e8 01 00 00 00 4c 8d 45 c0 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_92_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.92.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.92.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 21 instructions, picblockhash 0x18b4d923c7b28a82
        $b0 = { 48 8b 03 48 8d 0d ?? ?? ?? ?? 48 89 4d 10 48 8d 15 ?? ?? ?? ?? 48 89 55 18 48 c7 45 20 00 00 00 00 66 c7 45 28 12 00 48 89 4d c0 48 c7 45 c8 01 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 4d e0 48 c7 45 e8 01 00 00 00 48 8d 4d 10 48 89 4d d0 48 c7 45 d8 02 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 c0 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 21 instructions, picblockhash 0xa5db50bfa0bbd6e8
        $b1 = { 41 0f 10 47 40 0f 29 45 00 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 41 0f 10 5f 30 0f 29 5d f0 0f 29 55 e0 0f 29 4d d0 0f 29 45 c0 48 8b 03 48 8d 4d c0 48 89 4d b0 48 8d 0d ?? ?? ?? ?? 48 89 4d b8 48 8d 0d ?? ?? ?? ?? 48 89 4d 10 48 c7 45 18 01 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 4d 30 48 c7 45 38 01 00 00 00 }
        // 20 instructions, picblockhash 0xf8cd85bff8f2db8b
        $b2 = { 41 0f 10 47 40 0f 29 45 00 41 0f 10 07 41 0f 10 4f 10 41 0f 10 57 20 41 0f 10 5f 30 0f 29 5d f0 0f 29 55 e0 0f 29 4d d0 0f 29 45 c0 48 8b 03 48 8d 4d c0 48 89 4d b0 48 8d 0d ?? ?? ?? ?? 48 89 4d b8 48 8d 0d ?? ?? ?? ?? 48 89 4d 10 48 c7 45 18 01 00 00 00 48 c7 45 30 00 00 00 00 eb ?? }
        // 19 instructions, picblockhash 0xa05cf8caa41c30a7
        $b3 = { 48 8d 4b 18 48 89 4d 10 48 8d 0d ?? ?? ?? ?? 48 89 4d 18 48 8d 0d ?? ?? ?? ?? 48 89 4d c0 48 c7 45 c8 02 00 00 00 48 8d 0d ?? ?? ?? ?? 48 89 4d e0 48 c7 45 e8 01 00 00 00 4c 8d 65 10 4c 89 65 d0 48 c7 45 d8 01 00 00 00 48 8b 08 48 8b 50 08 4c 8d 45 c0 e8 ?? ?? ?? ?? 84 c0 0f 85 ?? ?? ?? ?? }
        // 19 instructions, picblockhash 0xdd09da2e8f1214eb
        $b4 = { 55 56 57 48 83 ec 50 48 8d 6c 24 50 48 89 ce 48 8b 11 48 8d 04 12 48 83 f8 05 bf 04 00 00 00 48 0f 43 f8 4c 8b 41 08 48 c7 44 24 28 10 00 00 00 48 c7 44 24 20 08 00 00 00 48 8d 4d e8 49 89 f9 e8 ?? ?? ?? ?? 83 7d e8 01 74 ?? }
        // 16 instructions, picblockhash 0x0fe3e0b48dc5818d
        $b5 = { 8d 90 00 36 65 c4 45 31 c0 49 83 f9 02 41 0f 92 c1 0f 43 d0 48 8b 01 8b 49 08 45 31 d2 39 ce 41 0f 97 c2 45 31 db 48 39 c7 41 0f 97 c3 45 0f 44 da 45 84 db 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_93_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.93.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.93.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 21 instructions, picblockhash 0xcf0bd37b0a24d817
        $b0 = { 55 56 57 48 83 ec 40 48 8d 6c 24 40 48 89 ce 48 ff c2 48 8b 01 48 8d 0c 00 48 39 ca 48 0f 46 d1 48 83 fa 05 bf 04 00 00 00 48 0f 43 fa 4c 8b 46 08 48 8d 4d e8 48 89 c2 49 89 f9 e8 ?? ?? ?? ?? 83 7d e8 01 75 ?? }
        // 16 instructions, picblockhash 0xbad12066ca2ac908
        $b1 = { 55 48 83 ec 50 48 8d 6c 24 50 48 89 4d f8 48 89 55 f0 48 8d 45 f8 48 89 45 d0 48 8d 05 ?? ?? ?? ?? 48 89 45 d8 48 8d 4d f0 48 89 4d e0 48 89 45 e8 48 8d 0d ?? ?? ?? ?? 48 8d 55 d0 e8 ?? ?? ?? ?? cc }
        // 11 instructions, picblockhash 0x6c7b7ffb32a228bd
        $b2 = { 45 31 c9 4c 39 ea 41 0f 95 c1 49 01 d1 31 c0 4d 39 e9 0f 95 c0 4c 01 c8 41 b9 03 00 00 00 41 80 fa f0 0f 82 ?? ?? ?? ?? }
        // 10 instructions, picblockhash 0x9adf09d74c264114
        $b3 = { 41 0f b6 02 83 e2 1f c1 e2 06 83 e0 3f 01 d0 05 00 d8 00 00 66 89 45 06 4d 89 e1 49 29 c9 0f 82 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x1fd7ef5d0eaf1eda
        $b4 = { 48 89 4d 28 48 89 45 30 45 31 db 48 39 d0 41 0f 92 c3 48 8d 05 ?? ?? ?? ?? 41 ba 01 00 00 00 4c 0f 42 d0 4f 8d 1c 9b }
        // 7 instructions, picblockhash 0xc428c7746568e347
        $b5 = { 4d 01 cc 31 d2 4c 39 e8 0f 95 c2 48 01 c2 4c 39 e8 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_94_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.94.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.94.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 14 instructions, picblockhash 0x182b018349525e22
        $b0 = { 4d 8b 54 11 f8 4d 8b 1c 11 4d 89 d6 4d 31 fe 4d 01 ee 4d 09 d6 4d 89 da 4d 31 fa 4d 01 ea 4d 09 da 4d 21 f2 49 f7 d2 49 85 f2 75 ?? }
        // 10 instructions, picblockhash 0xc87ac7773dc7f0a2
        $b1 = { 4c 89 c0 31 d2 48 f7 b5 c8 01 00 00 49 89 c0 31 d2 49 f7 f2 49 89 c1 4d 01 c1 49 81 f9 c8 01 00 00 72 ?? }
        // 9 instructions, picblockhash 0x9135e97e07e2169f
        $b2 = { 42 0f b6 0c 0e 44 8d 51 bf 41 83 e2 df 41 83 c2 0a 8d 41 d0 83 f9 3a 41 0f 43 c2 83 f8 10 73 ?? }
        // 9 instructions, picblockhash 0xa6a9f33108c174f1
        $b3 = { 48 89 4d 28 4c 89 45 30 45 31 db 49 39 d0 41 0f 92 c3 4c 8d 05 ?? ?? ?? ?? 41 ba 01 00 00 00 4d 0f 42 d0 4f 8d 1c 9b }
        // 7 instructions, picblockhash 0x889bcf21923140a0
        $b4 = { 48 89 f3 4c 89 ee 4d 89 fd 45 31 f6 4c 89 e7 4d 89 e7 eb ?? }
        // 6 instructions, picblockhash 0x1b71eeba65e8b382
        $b5 = { 89 d0 83 e0 1f 46 0f b6 5c 09 01 41 83 e3 3f 80 fa df 76 ?? }
    condition:
        3 of them
}

rule rustc_std_1_95_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.95.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.95.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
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
        // 12 instructions, picblockhash 0xdd6f2e910400c94c
        $b5 = { 48 89 54 24 10 55 41 57 41 56 41 54 56 57 53 48 83 ec 20 48 8d 6a 40 e8 ?? ?? ?? ?? cc }
    condition:
        3 of them
}

rule rustc_std_1_97_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.97.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.97.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 21 instructions, picblockhash 0x64cdff870d38ac67
        $b0 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec c8 00 00 00 48 8d ac 24 80 00 00 00 0f 10 01 0f 10 49 10 0f 10 51 20 0f 10 59 30 0f 29 5d 30 0f 29 55 20 0f 29 4d 10 0f 29 45 00 0f b6 45 38 3c 02 0f 85 ?? ?? ?? ?? }
        // 17 instructions, picblockhash 0x8760cc80212e09ee
        $b1 = { 55 41 57 41 56 56 57 53 48 83 ec 48 48 8d 6c 24 40 48 c7 45 00 fe ff ff ff c7 45 f8 00 00 00 00 c6 45 fc 00 be 3c 00 00 00 48 8d 3d ?? ?? ?? ?? 48 8d 5d f0 4c 8d 75 f8 4c 8d 3d ?? ?? ?? ?? eb ?? }
        // 17 instructions, picblockhash 0xf73ab3961fff8f77
        $b2 = { 55 41 57 41 56 56 57 53 48 83 ec 48 48 8d 6c 24 40 48 c7 45 00 fe ff ff ff c7 45 f8 00 00 00 00 c6 45 fc 00 be 44 00 00 00 48 8d 3d ?? ?? ?? ?? 48 8d 5d f0 4c 8d 75 f8 4c 8d 3d ?? ?? ?? ?? eb ?? }
        // 15 instructions, picblockhash 0x1dcedabaa2e89f8d
        $b3 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 88 00 00 00 48 8d ac 24 80 00 00 00 48 89 d7 48 89 ce 0f b6 52 38 80 fa 03 75 ?? }
        // 15 instructions, picblockhash 0xf3be720a72774e31
        $b4 = { 48 89 b5 08 04 00 00 48 89 85 00 04 00 00 48 8b 45 b8 48 89 85 28 04 00 00 48 c7 85 10 04 00 00 00 00 00 00 48 c7 85 18 04 00 00 02 00 00 00 48 c7 85 20 04 00 00 00 00 00 00 41 b8 00 02 00 00 b8 02 00 00 00 48 89 85 f8 03 00 00 31 f6 31 ff 45 31 f6 49 81 f8 01 02 00 00 73 ?? }
        // 14 instructions, picblockhash 0xd9f412f29daf1b42
        $b5 = { 41 c6 44 24 18 01 49 29 c6 49 8b 54 24 08 48 89 45 f0 48 01 c2 b9 f5 ff ff ff 4d 89 f0 49 89 f1 e8 ?? ?? ?? ?? 90 48 89 45 c8 48 89 55 d0 48 83 f8 01 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_98_1_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.98.1 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.98.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 43 instructions, picblockhash 0x4fec87212aa081a7
        $b0 = { 89 c8 c1 e0 0b 31 d2 81 f9 fc b2 01 00 41 b9 1b 00 00 00 4c 0f 42 ca 4d 8d 51 0d 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 34 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 07 47 8b 5c 90 1c 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 51 03 47 8b 5c 88 0c 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 02 47 8b 5c 90 08 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 b5 05 00 00 49 83 fa 34 77 ?? }
        // 34 instructions, picblockhash 0xb1cfbb37fce0b85b
        $b1 = { 89 c8 c1 e0 0b 31 d2 81 f9 bd 10 01 00 0f 93 c2 4c 8d 0c 92 48 8d 14 92 48 83 c2 03 4c 8d 05 ?? ?? ?? ?? 47 8b 54 88 0c 41 c1 e2 0b 41 39 c2 49 0f 47 d1 4c 8d 4a 01 45 8b 54 90 04 41 c1 e2 0b 41 39 c2 4c 0f 47 ca 49 8d 51 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 49 0f 47 d1 45 8b 14 90 41 c1 e2 0b 45 31 c9 41 39 c2 41 0f 94 c1 49 11 d1 43 8b 04 88 c1 e8 15 ba 2b 00 00 00 49 83 f9 09 77 ?? }
        // 33 instructions, picblockhash 0xd87403c8f6cf4a9b
        $b2 = { 89 c8 c1 e0 0b 31 d2 81 f9 00 fe 00 00 41 b9 06 00 00 00 4c 0f 42 ca 4d 8d 51 03 4c 8d 05 ?? ?? ?? ?? 47 8b 5c 88 0c 41 c1 e3 0b 41 39 c3 4d 0f 47 d1 4d 8d 4a 01 47 8b 5c 90 04 41 c1 e3 0b 41 39 c3 4d 0f 47 ca 4d 8d 59 01 47 8b 54 88 04 41 c1 e2 0b 41 39 c2 4d 0f 47 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 23 00 00 00 49 83 fa 0a 77 ?? }
        // 26 instructions, picblockhash 0x0ebcf96c2e648b09
        $b3 = { 48 89 d7 41 0f b6 01 88 45 07 4c 8b 22 44 0f b6 5a 10 31 c0 41 83 fb 03 14 ff 4c 8b 72 08 0c 07 48 89 45 e0 0f b6 42 3a 88 45 05 48 8b 42 30 48 8d 48 01 48 85 c0 48 0f 44 c8 4c 8b 52 20 49 8d 1c 0a 48 83 c3 02 4d 8d 2c 0a 49 83 c5 08 49 83 c2 04 4d 89 f7 44 88 45 06 eb ?? }
        // 23 instructions, picblockhash 0x9c39b049524edebc
        $b4 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 88 00 00 00 48 8d ac 24 80 00 00 00 48 89 d7 48 89 ce 0f b6 42 38 0f b6 4a 39 3c 03 0f 94 c2 80 f9 03 41 0f 94 c0 41 08 d0 38 c8 0f 97 c2 44 08 c2 74 ?? }
        // 22 instructions, picblockhash 0x84a5f56271afe2d4
        $b5 = { 55 41 57 41 56 41 55 41 54 56 57 53 48 83 ec 48 48 8d 6c 24 40 49 89 c9 0f b6 72 38 44 0f b6 42 39 41 80 f8 03 0f 94 c0 40 80 fe 03 0f 94 c1 08 c1 44 38 c6 0f 97 c0 08 c8 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_99_0_x86_64_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.99.0 among the swept versions, present in every profile cell"
        target = "x86_64-pc-windows-msvc"
        rustc_version = "1.99.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
        provisional = "true"
        provisional_reason = "newest version in the sweep: no newer release to test uniqueness against"
    strings:
        // 45 instructions, picblockhash 0xb7db2e6e2a16000e
        $b0 = { 56 89 c8 c1 e0 0b 31 d2 81 f9 f3 1e 01 00 41 ba 12 00 00 00 4c 0f 42 d2 4d 8d 5a 09 4c 8d 0d ?? ?? ?? ?? 41 b8 ff ff 1f 00 43 8b 74 91 24 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 04 43 8b 74 99 10 44 21 c6 39 f1 4d 0f 42 d3 4d 8d 5a 02 43 8b 74 91 08 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 01 43 8b 74 99 04 44 21 c6 39 f1 4d 0f 42 d3 49 8d 72 01 47 8b 5c 91 04 45 21 c3 44 39 d9 49 0f 42 f2 45 8b 14 b1 41 c1 e2 0b 45 31 db 41 39 c2 41 0f 94 c3 49 11 f3 43 8b 04 99 c1 e8 15 41 ba 97 03 00 00 49 83 fb 22 77 ?? }
        // 45 instructions, picblockhash 0x3252a5a49886b0a0
        $b1 = { 56 89 c8 c1 e0 0b 31 d2 81 f9 fc b2 01 00 41 ba 1b 00 00 00 4c 0f 42 d2 4d 8d 5a 0d 4c 8d 0d ?? ?? ?? ?? 41 b8 ff ff 1f 00 43 8b 74 91 34 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 07 43 8b 74 99 1c 44 21 c6 39 f1 4d 0f 42 d3 4d 8d 5a 03 43 8b 74 91 0c 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 02 43 8b 74 99 08 44 21 c6 39 f1 4d 0f 42 d3 49 8d 72 01 47 8b 5c 91 04 45 21 c3 44 39 d9 49 0f 42 f2 45 8b 14 b1 41 c1 e2 0b 45 31 db 41 39 c2 41 0f 94 c3 49 11 f3 43 8b 04 99 c1 e8 15 41 ba b5 05 00 00 49 83 fb 34 77 ?? }
        // 44 instructions, picblockhash 0xc9789f163ddb33be
        $b2 = { 45 31 c9 81 f9 ab 0e 01 00 41 0f 93 c1 89 c8 c1 e0 0b 41 c1 e1 04 4d 8d 51 08 4c 8d 05 ?? ?? ?? ?? ba ff ff 1f 00 47 8b 5c 88 20 41 21 d3 44 39 d9 4d 0f 42 d1 4d 8d 4a 04 47 8b 5c 90 10 41 21 d3 44 39 d9 4d 0f 42 ca 4d 8d 51 02 47 8b 5c 88 08 41 21 d3 44 39 d9 4d 0f 42 d1 4d 8d 4a 01 47 8b 5c 90 04 41 21 d3 44 39 d9 4d 0f 42 ca 4d 8d 59 01 47 8b 54 88 04 41 21 d2 44 39 d1 4d 0f 42 d9 47 8b 0c 98 41 c1 e1 0b 45 31 d2 41 39 c1 41 0f 94 c2 4d 11 da 43 8b 04 90 c1 e8 15 41 b9 ff 02 00 00 49 83 fa 1f 77 ?? }
        // 35 instructions, picblockhash 0x46137a200ecf9a12
        $b3 = { 56 89 c8 c1 e0 0b 31 d2 81 f9 00 fe 00 00 41 ba 06 00 00 00 4c 0f 42 d2 4d 8d 5a 03 4c 8d 0d ?? ?? ?? ?? 41 b8 ff ff 1f 00 43 8b 74 91 0c 44 21 c6 39 f1 4d 0f 42 da 4d 8d 53 01 43 8b 74 99 04 44 21 c6 39 f1 4d 0f 42 d3 49 8d 72 01 47 8b 5c 91 04 45 21 c3 44 39 d9 49 0f 42 f2 45 8b 14 b1 41 c1 e2 0b 45 31 db 41 39 c2 41 0f 94 c3 49 11 f3 43 8b 04 99 c1 e8 15 41 ba 23 00 00 00 49 83 fb 0a 77 ?? }
        // 35 instructions, picblockhash 0x020b28c7e843d8f8
        $b4 = { 89 c8 c1 e0 0b 31 d2 81 f9 bd 10 01 00 0f 93 c2 4c 8d 04 92 4c 8d 14 92 49 83 c2 03 4c 8d 0d ?? ?? ?? ?? ba ff ff 1f 00 47 8b 5c 81 0c 41 21 d3 44 39 d9 4d 0f 42 d0 4d 8d 42 01 47 8b 5c 91 04 41 21 d3 44 39 d9 4d 0f 42 c2 4d 8d 58 01 47 8b 54 81 04 41 21 d2 44 39 d1 4d 0f 42 d8 47 8b 04 99 41 c1 e0 0b 45 31 d2 41 39 c0 41 0f 94 c2 4d 11 da 43 8b 04 91 c1 e8 15 41 b8 2b 00 00 00 49 83 fa 09 77 ?? }
        // 24 instructions, picblockhash 0xe68865e18fb0ab03
        $b5 = { 89 c8 c1 e0 0b 45 31 c0 81 f9 88 1f 00 00 41 0f 93 c0 4d 8d 58 01 4c 8d 0d ?? ?? ?? ?? ba ff ff 1f 00 47 8b 54 81 04 41 21 d2 44 39 d1 4d 0f 42 d8 47 8b 04 99 41 c1 e0 0b 45 31 d2 41 39 c0 41 0f 94 c2 4d 11 da 44 89 d0 41 8b 04 81 c1 e8 15 41 b8 15 00 00 00 49 83 fa 01 77 ?? }
    condition:
        3 of them
}
