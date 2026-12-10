rule rustc_std_1_42_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.42.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.42.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 17 instructions, picblockhash 0xf7753d0fae89df5d
        $b0 = { c1 ea 12 80 ca f0 88 16 89 ca c1 ea 0c 80 e2 3f 80 ca 80 88 56 01 89 ca 80 e1 3f c1 ea 06 80 c9 80 80 e2 3f 80 ca 80 88 56 02 88 4e 03 b9 04 00 00 00 }
        // 15 instructions, picblockhash 0x654e1d983e2db55d
        $b1 = { 55 53 57 56 83 ec 1c 8b 74 24 34 e8 ?? ?? ?? ?? 5f 8b 46 1c 6a 27 ff 76 18 ff 50 10 83 c4 08 84 c0 74 ?? }
        // 14 instructions, picblockhash 0xb6ee7d9f8ab5157e
        $b2 = { c1 ea 0c 80 e2 0f 80 ca e0 88 16 89 ca 80 e1 3f c1 ea 06 80 c9 80 80 e2 3f 80 ca 80 88 56 01 88 4e 02 b9 03 00 00 00 eb ?? }
        // 11 instructions, picblockhash 0x09dde781cb1a5c64
        $b3 = { 89 ca 80 e1 3f 89 f0 c1 ea 06 80 c9 80 80 e2 1f 80 ca c0 88 16 88 4e 01 b9 02 00 00 00 eb ?? }
        // 9 instructions, picblockhash 0x8c540d8208d2fa42
        $b4 = { 8b 43 e8 89 44 24 0c 0f b6 03 88 44 24 28 8b 43 ec 89 44 24 08 8b 4b f8 85 c9 74 ?? }
        // 6 instructions, picblockhash 0xc39c1a0e9093a1bc
        $b5 = { 8b 44 24 0c 8a 0c 24 31 d2 89 46 04 88 4e 20 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_43_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.43.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.43.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 16 instructions, picblockhash 0x2c4137a04da68a3e
        $b0 = { 55 53 57 56 83 ec 1c 8b 74 24 34 e8 ?? ?? ?? ?? 58 89 04 24 8b 46 1c 6a 27 ff 76 18 ff 50 10 83 c4 08 84 c0 74 ?? }
        // 15 instructions, picblockhash 0x131b1c5e7fbd752a
        $b1 = { 8b 4e 08 8b 44 24 1c 8d 14 39 89 56 08 03 0e 57 50 51 e8 ?? ?? ?? ?? 83 c4 0c 31 c0 83 c4 0c 5e 5f c3 }
        // 15 instructions, picblockhash 0x3753c9fd6b1a0a4f
        $b2 = { 57 56 83 ec 0c 8b 44 24 18 8b 7c 24 20 89 e1 8b 30 89 f2 6a 01 57 ff 76 08 e8 ?? ?? ?? ?? 83 c4 0c 83 3c 24 01 74 ?? }
        // 14 instructions, picblockhash 0x0c56b44f5cc35ba9
        $b3 = { 8b 47 08 8d 0c 18 89 4f 08 03 07 53 56 50 e8 ?? ?? ?? ?? 83 c4 24 5e 5f 5b 5d c3 }
        // 13 instructions, picblockhash 0x95a02ea98f9e2882
        $b4 = { 8b 46 08 8d 0c 18 89 4e 08 03 06 53 57 50 e8 ?? ?? ?? ?? 83 c4 1c 5e 5f 5b c3 }
        // 13 instructions, picblockhash 0xf5aea48993fcc6bd
        $b5 = { 55 53 57 56 83 ec 18 8b 41 08 8b 5c 24 2c 89 cf 31 ed 89 d6 b9 00 00 00 00 83 f8 03 72 ?? }
    condition:
        3 of them
}

rule rustc_std_1_44_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.44.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.44.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 42 instructions, picblockhash 0x7897d1b104059517
        $b0 = { 55 89 e5 53 57 56 83 ec 5c 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 10 cc 42 00 89 cb 8b 45 08 89 d6 64 8b 0d 00 00 00 00 89 4d e8 8d 4d e8 64 89 0d 00 00 00 00 c7 45 98 bc 50 44 00 c7 45 9c 04 00 00 00 c7 45 a0 00 00 00 00 8b 0b 8b 78 20 8d 45 98 89 4d c4 8b 4b 04 c7 45 c8 00 6f 40 00 89 4d cc 8b 4b 08 c7 45 d0 00 6f 40 00 89 4d d4 8d 4d c4 c7 45 d8 00 bb 41 00 89 4d a8 c7 45 ac 03 00 00 00 8d 4d bc 50 52 51 ff d7 83 c4 0c 8a 45 bc 3c 03 77 ?? }
        // 23 instructions, picblockhash 0xfd346eebaff412f5
        $b1 = { 56 83 ec 18 8b 44 24 28 8b 4c 24 24 8b 74 24 20 f2 0f 10 40 10 f2 0f 10 10 f2 0f 10 48 08 8b 11 8b 49 04 89 e0 f2 0f 11 44 24 10 f2 0f 11 4c 24 08 f2 0f 11 14 24 50 52 56 ff 51 20 83 c4 0c 89 f0 83 c4 18 5e c3 }
        // 17 instructions, picblockhash 0xda7276826c801402
        $b2 = { 55 89 e5 53 57 56 83 ec 40 8b 7d 14 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 70 ca 42 00 8b 75 08 8d 45 e8 64 8b 0d 00 00 00 00 85 ff 89 4d e8 64 a3 00 00 00 00 0f 84 ?? ?? ?? ?? }
        // 16 instructions, picblockhash 0xe761ad7985acfe21
        $b3 = { 55 89 e5 53 57 56 83 ec 40 8b 5d 14 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 90 ca 42 00 8d 45 e8 64 8b 0d 00 00 00 00 85 db 89 4d e8 64 a3 00 00 00 00 0f 84 ?? ?? ?? ?? }
        // 16 instructions, picblockhash 0xd90df91caf1dd3f9
        $b4 = { 55 89 e5 53 57 56 83 ec 40 8b 7d 14 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 80 ca 42 00 8d 45 e8 64 8b 0d 00 00 00 00 85 ff 89 4d e8 64 a3 00 00 00 00 0f 84 ?? ?? ?? ?? }
        // 13 instructions, picblockhash 0xfecfd662e099fb04
        $b5 = { 55 53 57 56 83 ec 0c 8b 5c 24 24 8b 42 08 89 ce 8b 4a 04 89 d7 01 d8 39 c8 76 ?? }
    condition:
        3 of them
}

rule rustc_std_1_45_2_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.45.2 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.45.2"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 17 instructions, picblockhash 0x69412541e90d78ea
        $b0 = { 89 f9 89 da e8 ?? ?? ?? ?? 89 e9 8b 6f 08 8b 07 01 e8 53 51 50 e8 ?? ?? ?? ?? 83 c4 0c 01 dd 89 6f 08 89 5e 04 c7 06 00 00 00 00 eb ?? }
        // 14 instructions, picblockhash 0xdcf023d041360d41
        $b1 = { 8b 4d 0c 8b 01 8b 49 04 c7 46 38 ff ff ff ff 57 ff 76 0c 50 8d 46 10 50 ff 51 10 83 c4 10 8b 4e 10 83 f9 01 75 ?? }
        // 13 instructions, picblockhash 0x38534282407f80a5
        $b2 = { 55 83 ec 0c 8d 75 b4 8b 6e 38 8b 46 1c 8b 08 8b 50 04 e8 ?? ?? ?? ?? 8b 4e 18 e8 ?? ?? ?? ?? 83 c4 0c 5d c3 }
        // 10 instructions, picblockhash 0x8c7e8e382897bff5
        $b3 = { 8d 4e 10 c7 46 38 ff ff ff ff ba f4 ff ff ff 50 57 e8 ?? ?? ?? ?? 83 c4 08 8b 4e 10 83 f9 01 75 ?? }
        // 9 instructions, picblockhash 0x9b59ff8c7c7ca2aa
        $b4 = { 55 83 ec 0c 8d 75 cc 8b 6e 20 8d 4e 08 e8 ?? ?? ?? ?? 83 c4 0c 5d c3 }
        // 9 instructions, picblockhash 0xb77d9d25e7859430
        $b5 = { c7 46 38 01 00 00 00 8d 4e 20 ba 0e 00 00 00 6a 1c 68 f4 38 44 00 e8 ?? ?? ?? ?? 83 c4 08 f2 0f 10 46 20 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_46_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.46.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.46.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 21 instructions, picblockhash 0xfff6c64bb2d81312
        $b0 = { 56 83 ec 24 f2 0f 10 41 10 f2 0f 10 11 f2 0f 10 49 08 8d 44 24 04 89 e1 8d 74 24 1c f2 0f 11 44 24 14 f2 0f 11 4c 24 0c f2 0f 11 54 24 04 50 51 56 e8 ?? ?? ?? ?? 83 c4 0c 89 f1 e8 ?? ?? ?? ?? 83 c4 24 5e c3 }
        // 18 instructions, picblockhash 0xdd53b409c7832d29
        $b1 = { 89 f9 89 da e8 ?? ?? ?? ?? 89 74 24 10 8b 77 08 8b 07 01 f0 53 ff 75 08 50 e8 ?? ?? ?? ?? 83 c4 0c 8b 44 24 10 01 de 89 77 08 89 58 04 c7 00 00 00 00 00 eb ?? }
        // 15 instructions, picblockhash 0x743207b02113acd0
        $b2 = { 55 89 e5 53 57 56 83 e4 f8 83 ec 18 89 ce 8b 5d 0c 8b 4a 08 8b 42 04 89 d7 01 d9 39 c1 76 ?? }
        // 14 instructions, picblockhash 0x8c802a2a7b62419e
        $b3 = { 8b 4d 0c 8b 01 8b 49 04 c7 46 38 ff ff ff ff 57 ff 76 0c 50 8d 46 10 50 ff 51 10 83 c4 10 8b 46 10 83 f8 01 75 ?? }
        // 13 instructions, picblockhash 0xf0c6ffac717eb5a7
        $b4 = { 55 83 ec 0c 8d 75 c4 8b 6e 28 8b 46 0c 8b 08 8b 50 04 e8 ?? ?? ?? ?? 8b 4e 08 e8 ?? ?? ?? ?? 83 c4 0c 5d c3 }
        // 11 instructions, picblockhash 0x63fd4e85ba4aa6b1
        $b5 = { 89 5e 04 c7 46 38 ff ff ff ff 8d 4e 10 ba f4 ff ff ff 50 57 e8 ?? ?? ?? ?? 83 c4 08 8b 46 10 83 f8 01 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_48_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.48.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.48.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 18 instructions, picblockhash 0x763222eee42483e6
        $b0 = { 89 45 d8 8d 43 14 b9 94 2e 44 00 ba 17 00 00 00 89 7d d4 89 5d e0 c7 45 f0 00 00 00 00 89 45 dc e8 ?? ?? ?? ?? 85 c0 b8 e0 a5 42 00 0f 44 d0 89 15 ?? ?? ?? ?? 8b 7d d4 8b 5d e0 8b 45 d8 81 fa e0 a5 42 00 75 ?? }
        // 12 instructions, picblockhash 0xaf05e6e97563e7e2
        $b1 = { b9 94 2e 44 00 ba 17 00 00 00 89 45 dc c7 45 f0 00 00 00 00 e8 ?? ?? ?? ?? 85 c0 b8 e0 a5 42 00 0f 44 d0 89 15 ?? ?? ?? ?? 8b 45 dc 81 fa e0 a5 42 00 74 ?? }
        // 12 instructions, picblockhash 0x8db6a76a1208c886
        $b2 = { 53 57 56 83 ec 08 89 ce 8b 5c 24 1c 8b 4a 08 8b 42 04 89 d7 01 d9 39 c1 76 ?? }
        // 12 instructions, picblockhash 0x9cb95b6343c37157
        $b3 = { 6a 00 6a ff 51 50 ff d2 8b 45 b8 0f b6 48 04 8b 75 dc 8b 7d b4 84 c9 0f b6 4d bc 0f 85 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0xb014e8da2004b884
        $b4 = { 89 4d b0 b9 2c 2e 44 00 ba 19 00 00 00 89 45 ac e8 ?? ?? ?? ?? 85 c0 b8 a0 a5 42 00 0f 44 d0 89 15 ?? ?? ?? ?? 8b 45 ac 8b 4d b0 }
        // 9 instructions, picblockhash 0x49513995268098cb
        $b5 = { b9 e0 2e 44 00 ba 17 00 00 00 89 45 dc e8 ?? ?? ?? ?? 85 c0 b8 60 a6 42 00 0f 44 d0 89 15 ?? ?? ?? ?? 8b 45 dc }
    condition:
        3 of them
}

rule rustc_std_1_49_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.49.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.49.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 17 instructions, picblockhash 0x86273f1563444a16
        $b0 = { 83 ec 18 8b 44 24 20 8b 4c 24 1c f2 0f 10 40 10 f2 0f 10 10 f2 0f 10 48 08 8b 11 8b 49 04 89 e0 f2 0f 11 44 24 10 f2 0f 11 4c 24 08 f2 0f 11 14 24 50 52 ff 51 28 83 c4 20 c3 }
        // 17 instructions, picblockhash 0xa186bd830c221253
        $b1 = { 55 89 e5 53 57 56 83 ec 28 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 30 c5 42 00 8b 75 10 8d 45 e8 64 8b 0d 00 00 00 00 85 f6 89 4d e8 64 a3 00 00 00 00 b0 03 0f 84 ?? ?? ?? ?? }
        // 16 instructions, picblockhash 0x89f857d628fec306
        $b2 = { 0f a4 d7 08 c1 e2 08 0f b6 f0 09 d6 ff 75 e0 e8 ?? ?? ?? ?? 8b 45 e8 89 fa 64 a3 00 00 00 00 89 f0 83 c4 48 5e 5f 5b 5d c3 }
        // 13 instructions, picblockhash 0xf292e9fbcd1971fe
        $b3 = { 89 4d c8 89 55 cc c7 45 f0 00 00 00 00 89 4d d4 51 89 55 d8 ff 52 1c 83 c4 04 89 d6 8b 4d d4 8b 55 d8 3c 03 77 ?? }
        // 13 instructions, picblockhash 0x5518da9f2d4282c0
        $b4 = { 56 8b 44 24 0c 8b 74 24 08 8b 48 04 ff 74 24 14 ff 74 24 14 ff 30 56 ff 51 14 83 c4 10 89 f0 5e c3 }
        // 12 instructions, picblockhash 0x357310cb33f1d414
        $b5 = { 89 4d dc b9 98 3d 44 00 ba 17 00 00 00 c7 45 f0 00 00 00 00 e8 ?? ?? ?? ?? 85 c0 b9 30 b2 42 00 0f 44 d1 89 15 ?? ?? ?? ?? 8b 4d dc 81 fa 30 b2 42 00 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_50_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.50.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.50.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 18 instructions, picblockhash 0x2d8926d1d882c242
        $b0 = { 55 89 e5 53 57 56 83 ec 18 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 50 d1 42 00 89 cf 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 8b 1f a1 ?? ?? ?? ?? 85 c0 74 ?? }
        // 11 instructions, picblockhash 0x48a643bc6cde9708
        $b1 = { b9 9c 4d 44 00 ba 1c 00 00 00 6a 0d 68 b8 4d 44 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 70 bf 42 00 0f 45 c2 a3 ?? ?? ?? ?? c3 }
        // 11 instructions, picblockhash 0x21b38189df89e92c
        $b2 = { b9 04 4e 44 00 ba 05 00 00 00 6a 12 68 09 4e 44 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 00 c0 42 00 0f 45 c2 a3 ?? ?? ?? ?? c3 }
        // 11 instructions, picblockhash 0xadfa97946be888aa
        $b3 = { b9 50 4c 44 00 ba 08 00 00 00 6a 17 68 58 4c 44 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 30 bd 42 00 0f 45 c2 a3 ?? ?? ?? ?? c3 }
        // 11 instructions, picblockhash 0x18d229186f315f11
        $b4 = { b9 9c 4d 44 00 ba 1c 00 00 00 6a 13 68 c5 4d 44 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 c0 bf 42 00 0f 45 c2 a3 ?? ?? ?? ?? c3 }
        // 11 instructions, picblockhash 0x5daf0eeda5284432
        $b5 = { b9 04 4e 44 00 ba 05 00 00 00 6a 13 68 2c 4e 44 00 e8 ?? ?? ?? ?? 83 c4 08 85 c0 b8 50 c0 42 00 0f 45 c2 a3 ?? ?? ?? ?? c3 }
    condition:
        3 of them
}

rule rustc_std_1_52_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.52.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.52.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 28 instructions, picblockhash 0xe9ed5252cc2cb98b
        $b0 = { 55 89 e5 53 57 56 81 ec 40 04 00 00 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec e0 9b 42 00 89 4d c4 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 8d 85 b4 fb ff ff 68 00 04 00 00 6a 00 50 e8 ?? ?? ?? ?? 83 c4 0c a1 ?? ?? ?? ?? bb 00 02 00 00 c7 45 e0 00 00 00 00 c7 45 dc 00 00 00 00 89 45 d4 89 45 d8 81 fb 01 02 00 00 73 ?? }
        // 17 instructions, picblockhash 0xc02537af54feedb3
        $b1 = { 55 89 e5 53 57 56 83 ec 2c 8b 75 10 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 80 99 42 00 8d 45 e8 c6 45 e3 03 64 8b 0d 00 00 00 00 85 f6 89 4d e8 64 a3 00 00 00 00 0f 84 ?? ?? ?? ?? }
        // 15 instructions, picblockhash 0xa75a0dd119268ed5
        $b2 = { 85 c9 ba ff ff ff ff be 01 00 00 00 8d 58 08 89 7d e0 0f 49 d1 85 d2 0f 4e f2 29 f8 39 c8 0f 4e c1 c1 e8 03 0f af c6 8d 04 c5 f8 ff ff ff eb ?? }
        // 13 instructions, picblockhash 0x84d2863cac546939
        $b3 = { 0f a4 c2 08 c1 e0 08 0f b6 c9 09 c1 8b 45 e8 64 a3 00 00 00 00 89 c8 83 c4 28 5e 5f 5b 5d c3 }
        // 13 instructions, picblockhash 0x699969868a350dc2
        $b4 = { 0f a4 c2 08 c1 e0 08 0f b6 cb 09 c1 8b 45 e8 64 a3 00 00 00 00 89 c8 83 c4 28 5e 5f 5b 5d c3 }
        // 13 instructions, picblockhash 0x43dcdd0a3ee64572
        $b5 = { 0f b6 4d e3 0f a4 c2 08 c1 e0 08 09 c1 8b 45 e8 64 a3 00 00 00 00 89 c8 83 c4 2c 5e 5f 5b 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_53_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.53.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.53.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 27 instructions, picblockhash 0xcb5e46d2d8033996
        $b0 = { 55 89 e5 53 57 56 83 ec 30 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 30 7a 42 00 8d 45 e8 64 8b 15 00 00 00 00 89 55 e8 64 a3 00 00 00 00 8d 45 c4 f2 0f 10 41 10 f2 0f 10 11 f2 0f 10 49 08 8d 4d e0 f2 0f 11 45 d4 f2 0f 11 4d cc f2 0f 11 55 c4 50 51 e8 ?? ?? ?? ?? 83 c4 08 3c 03 75 ?? }
        // 25 instructions, picblockhash 0xeb8f7e9ea8db107c
        $b1 = { 68 18 51 45 00 e8 ?? ?? ?? ?? 8d 45 df c7 45 c4 bc f6 43 00 c7 45 c8 01 00 00 00 c7 45 cc 00 00 00 00 c7 45 b4 18 51 45 00 88 5d df c7 45 f0 01 00 00 00 89 45 9c 8d 45 9c c7 45 a0 30 0b 42 00 89 45 d4 8d 45 c4 c7 45 d8 01 00 00 00 50 56 ff d7 83 c4 08 89 d6 89 c3 68 18 51 45 00 e8 ?? ?? ?? ?? 80 fb 03 75 ?? }
        // 22 instructions, picblockhash 0xe5d53b028eef906d
        $b2 = { 85 c9 ba 16 fd 43 00 c7 45 b4 74 fe 43 00 c7 45 b8 02 00 00 00 c7 45 bc 00 00 00 00 c7 45 f0 00 00 00 00 0f 45 d1 b9 09 00 00 00 0f 45 c8 89 55 cc 8d 55 cc 89 4d d0 8d 4d d4 89 55 d4 c7 45 d8 b0 8f 40 00 89 4d c4 8d 4d b4 c7 45 c8 01 00 00 00 e8 ?? ?? ?? ?? 8b 45 dc f0 ff 08 75 ?? }
        // 20 instructions, picblockhash 0x80f0504c080ce7cf
        $b3 = { 89 e8 83 e1 3f c1 ed 04 83 04 24 03 c1 e0 0a c1 e1 18 81 e5 00 3f 00 00 25 00 00 3f 00 09 c8 09 c5 8d 84 2b f0 80 80 80 8b 1e 89 04 13 8b 56 08 8b 46 04 83 c2 04 29 d0 89 56 08 39 f8 72 ?? }
        // 15 instructions, picblockhash 0xd5c34e9acb42c901
        $b4 = { 03 17 53 55 52 e8 ?? ?? ?? ?? 83 c4 0c 01 5f 08 89 5e 04 c7 06 00 00 00 00 89 f0 5e 5f 5b 5d c3 }
        // 15 instructions, picblockhash 0x8ee69b59723e4696
        $b5 = { 89 f3 8b 75 e0 84 db 0f 94 c0 81 fe cb 00 00 00 0f 94 c1 31 d2 20 c1 8b 45 c8 0f 45 da 80 f1 01 0f b6 f9 8b 4d c4 85 c9 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_56_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.56.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.56.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 17 instructions, picblockhash 0x8208eec167e588ef
        $b0 = { 55 89 e5 53 57 56 83 ec 24 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 10 7c 42 00 89 ce 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 8b 0e 81 f9 ff ff ff 7f 73 ?? }
        // 14 instructions, picblockhash 0x747483312cf62082
        $b1 = { 89 c6 6a 00 ff 77 04 ff 15 ?? ?? ?? ?? 8b 07 b1 01 c7 45 f0 00 00 00 00 89 4d e0 56 89 7d dc ff d0 8b 7d dc 83 c4 04 eb ?? }
        // 12 instructions, picblockhash 0x60f1e6b6b26853b0
        $b2 = { 89 c6 6a 00 ff 77 04 ff 15 ?? ?? ?? ?? 8b 07 c7 45 f0 00 00 00 00 56 89 7d dc ff d0 8b 7d dc 83 c4 04 eb ?? }
        // 9 instructions, picblockhash 0x86dbb7b5178f0c9e
        $b3 = { a0 ?? ?? ?? ?? 8b 45 e8 64 a3 00 00 00 00 83 c4 18 5e 5f 5b 5d c2 0c 00 }
        // 9 instructions, picblockhash 0xaa07b6c576646777
        $b4 = { 89 c1 e8 ?? ?? ?? ?? 8b 48 10 89 c2 89 45 dc 83 c2 10 85 c9 0f 44 d1 74 ?? }
        // 6 instructions, picblockhash 0x824aa17345e2de5e
        $b5 = { c6 45 d8 00 c7 45 d4 00 00 00 00 c7 45 f0 00 00 00 00 e8 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_59_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.59.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.59.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 41 instructions, picblockhash 0x4ee744ada8781535
        $b0 = { 55 89 e5 53 57 56 83 ec 4c 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec b0 8b 42 00 89 cf 8b 45 08 64 8b 0d 00 00 00 00 89 4d e8 8d 4d e8 64 89 0d 00 00 00 00 c7 45 a8 5c 1f 44 00 c7 45 ac 04 00 00 00 c7 45 b0 00 00 00 00 8b 0f 8b 77 04 8b 5f 08 89 4d cc c7 45 d0 c0 31 41 00 89 75 d4 8d 75 cc c7 45 d8 c0 31 41 00 89 5d dc c7 45 e0 80 88 42 00 89 75 b8 8b 70 24 8d 45 a8 c7 45 bc 03 00 00 00 50 89 55 c8 52 ff d6 83 c4 08 3c 04 89 55 c4 89 45 c0 74 ?? }
        // 34 instructions, picblockhash 0x39cba26ca7227dd4
        $b1 = { 89 c8 89 ce 25 e0 ff 1f 00 3d e0 a6 02 00 8d 81 c7 48 fd ff 0f 95 c2 83 f8 07 0f 93 c0 81 e6 fe ff 1f 00 81 fe 1e b8 02 00 8d b1 5e 31 fd ff 0f 95 c4 20 c4 83 fe 0e 8d b1 1f 14 fd ff 0f 93 c0 20 e0 81 fe 1f 0c 00 00 8d b1 e2 05 fd ff 0f 93 c4 20 c4 81 fe e2 05 00 00 8d b1 b5 ec fc ff 0f 93 c0 20 e0 81 fe b5 ed 0a 00 0f 93 c4 20 c4 81 f9 f0 01 0e 00 0f 92 c0 20 e0 20 d0 5e c3 }
        // 34 instructions, picblockhash 0x4d3dd26796b5bce6
        $b2 = { 55 89 e5 53 57 56 83 e4 f8 81 ec a0 00 00 00 89 54 24 28 89 4c 24 04 f2 0f 11 44 24 60 8b 5c 24 64 8b 54 24 60 89 df 89 d8 89 de 89 5c 24 2c c1 ef 14 0f a4 d0 01 81 e6 ff ff 0f 00 81 e7 ff 07 00 00 25 ff ff 1f 00 8d 8e 00 00 10 00 85 ff 0f 44 c8 89 d8 89 4c 24 24 8d 0c 12 0f 45 ca 25 ff ff ff 7f 09 d0 e8 ?? ?? ?? ?? 58 89 04 24 74 ?? }
        // 26 instructions, picblockhash 0x9a06de16947f17ed
        $b3 = { 68 f0 90 45 00 ff 15 ?? ?? ?? ?? 8d 45 c0 c7 45 cc 1c 11 44 00 c7 45 d0 01 00 00 00 c7 45 d4 00 00 00 00 88 5d c0 c7 45 f0 00 00 00 00 89 45 a8 8d 45 a8 c7 45 ac 70 ff 41 00 89 45 dc 8d 45 cc c7 45 e0 01 00 00 00 50 ff 75 c8 ff d6 83 c4 08 89 c3 89 d6 68 f0 90 45 00 ff 15 ?? ?? ?? ?? 80 fb 04 89 75 d0 89 5d cc 74 ?? }
        // 21 instructions, picblockhash 0xcd230d67743a4fc2
        $b4 = { 8b 57 10 f2 0f 10 07 f2 0f 10 4f 08 c6 07 00 89 4f 0c 89 f9 89 47 10 89 54 24 20 31 d2 80 7c 24 04 00 f2 0f 11 4c 24 18 f2 0f 11 44 24 10 0f 95 c2 e8 ?? ?? ?? ?? f2 0f 10 44 24 10 f2 0f 10 4c 24 18 8b 4c 24 20 f2 0f 11 07 f2 0f 11 4f 08 89 4f 10 e9 ?? ?? ?? ?? }
        // 18 instructions, picblockhash 0xcaaf4636983f4c61
        $b5 = { f2 0f 10 07 8b 57 10 f2 0f 10 4f 08 c6 07 00 89 4f 0c 89 f9 89 47 10 89 54 24 1c f2 0f 11 4c 24 14 f2 0f 11 44 24 0c e8 ?? ?? ?? ?? f2 0f 10 44 24 0c f2 0f 10 4c 24 14 8b 4c 24 1c f2 0f 11 07 f2 0f 11 4f 08 89 4f 10 e9 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_60_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.60.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.60.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 41 instructions, picblockhash 0x7264e83368fd9ab1
        $b0 = { 55 89 e5 53 57 56 83 ec 48 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 60 85 42 00 89 cf 8b 45 08 8d 5d cc 89 d6 64 8b 0d 00 00 00 00 89 4d e8 8d 4d e8 64 89 0d 00 00 00 00 c7 45 ac dc 1f 44 00 c7 45 b0 04 00 00 00 c7 45 b4 00 00 00 00 89 5d bc c7 45 c0 03 00 00 00 8b 0f 8b 58 24 8d 45 ac 89 4d cc 8b 4f 04 c7 45 d0 40 32 41 00 89 4d d4 8b 4f 08 c7 45 d8 40 32 41 00 89 4d dc c7 45 e0 00 82 42 00 50 52 ff d3 83 c4 08 3c 04 89 55 c8 89 45 c4 74 ?? }
        // 37 instructions, picblockhash 0x149aafb6be2118d0
        $b1 = { 8a 46 05 8b 4d 0c c7 46 34 00 00 00 00 c6 46 06 00 89 4e 4c c7 46 50 00 00 00 00 84 c0 88 46 5c 8d 46 05 8d 4e 20 89 46 38 8d 46 34 89 4e 54 c7 46 58 e8 1b 44 00 0f 95 46 07 89 46 3c 8d 46 07 89 46 40 8d 46 06 89 46 44 8d 46 4c 89 46 48 ff 15 ?? ?? ?? ?? 89 46 1c ff 15 ?? ?? ?? ?? 89 46 18 68 d0 02 00 00 6a 00 8d be 80 01 00 00 57 e8 ?? ?? ?? ?? 83 c4 0c 57 e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? 85 c0 74 ?? }
        // 34 instructions, picblockhash 0x39d2cbd0d6740cab
        $b2 = { 89 c8 89 ce 25 e0 ff 1f 00 3d e0 a6 02 00 8d 81 c0 48 fd ff 0f 95 c2 83 f8 f9 0f 92 c0 81 e6 fe ff 1f 00 81 fe 1e b8 02 00 8d b1 50 31 fd ff 0f 95 c4 20 c4 83 fe f2 8d b1 00 08 fd ff 0f 92 c0 20 e0 81 fe e1 f3 ff ff 8d b1 00 00 fd ff 0f 92 c4 20 c4 81 fe 1e fa ff ff 8d b1 00 ff f1 ff 0f 92 c0 20 e0 81 fe 4b 12 f5 ff 0f 92 c4 20 c4 81 f9 f0 01 0e 00 0f 92 c0 20 e0 20 d0 5e c3 }
        // 28 instructions, picblockhash 0x418c8af2e14dda66
        $b3 = { 55 89 e5 53 57 56 81 ec 38 04 00 00 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 40 86 42 00 89 4d cc 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 8d 85 bc fb ff ff 68 00 04 00 00 6a 00 50 e8 ?? ?? ?? ?? 83 c4 0c bb 00 02 00 00 31 f6 c7 45 d0 02 00 00 00 c7 45 d4 00 00 00 00 c7 45 d8 00 00 00 00 c7 45 e0 02 00 00 00 81 fb 01 02 00 00 73 ?? }
        // 27 instructions, picblockhash 0x2a89c08305dc56b0
        $b4 = { 0f b6 55 df 0f b7 45 dd 8b 75 d9 0f b6 f9 c7 45 f0 00 00 00 00 c1 e2 10 09 d0 31 d2 0f a4 f0 08 c1 e6 08 80 f9 04 b9 02 00 00 00 0f 45 cf bf a4 16 44 00 0f 45 d6 0f 45 f8 0f b6 c1 09 d0 89 7d b8 89 45 b4 8d 45 b4 50 e8 ?? ?? ?? ?? 83 c4 04 8b 4d e0 f0 ff 09 75 ?? }
        // 25 instructions, picblockhash 0x12ef1aae2294dcf4
        $b5 = { 0f b6 55 e3 0f b7 45 e1 8b 75 dd 0f b6 f9 c7 45 f0 00 00 00 00 c1 e2 10 09 d0 31 d2 0f a4 f0 08 c1 e6 08 80 f9 04 b9 02 00 00 00 0f 45 cf bf a4 16 44 00 0f 45 d6 0f 45 f8 0f b6 c1 09 d0 89 7d b4 89 45 b0 8d 45 b0 50 e8 ?? ?? ?? ?? 83 c4 04 eb ?? }
    condition:
        3 of them
}

rule rustc_std_1_65_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.65.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.65.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 27 instructions, picblockhash 0xcb266c3fe6410c80
        $b0 = { 8d 45 9c c7 45 b4 68 35 44 00 c7 45 b8 02 00 00 00 c7 45 bc 00 00 00 00 c7 45 dc 00 00 00 00 c7 45 9c 1c 42 44 00 c7 45 a0 01 00 00 00 c7 45 a4 00 00 00 00 c7 45 ac d8 31 44 00 c6 45 e0 00 c7 45 b0 00 00 00 00 c7 45 f0 00 00 00 00 8d 4d dc 8d 55 d4 89 45 cc 8d 45 cc c7 45 d0 90 26 43 00 89 45 c4 8d 45 b4 c7 45 c8 01 00 00 00 50 51 52 e8 ?? ?? ?? ?? 83 c4 0c 80 7d d4 04 74 ?? }
        // 26 instructions, picblockhash 0x5070266d6332d247
        $b1 = { 55 89 e5 53 57 56 83 e4 f0 83 ec 60 89 e6 89 6e 48 89 66 4c c7 46 58 ff ff ff ff c7 46 54 30 ac 42 00 89 cf 8d 46 50 0f 57 c0 64 8b 0d 00 00 00 00 89 4e 50 64 a3 00 00 00 00 89 56 04 0f 29 46 10 8d 46 10 6a 10 50 ff 15 ?? ?? ?? ?? 84 c0 74 ?? }
        // 26 instructions, picblockhash 0x91e1e51af30716db
        $b2 = { 55 89 e5 53 57 56 83 ec 28 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec d0 a7 42 00 8b 4d 08 8d 55 e8 8b 45 0c 8b 7d 10 64 8b 35 00 00 00 00 89 75 e8 64 89 15 00 00 00 00 8b 31 8d 4d cc 8b 16 57 50 e8 ?? ?? ?? ?? 83 c4 08 0f b6 45 cc 3c 04 74 ?? }
        // 25 instructions, picblockhash 0xbbef050e6818aaa3
        $b3 = { 55 89 e5 53 57 56 83 ec 28 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec e0 a9 42 00 8b 75 08 8d 4d e8 8b 45 0c 8b 7d 10 64 8b 15 00 00 00 00 89 55 e8 64 89 0d 00 00 00 00 8d 4d cc 8b 16 57 50 e8 ?? ?? ?? ?? 83 c4 08 0f b6 45 cc 3c 04 74 ?? }
        // 19 instructions, picblockhash 0x734e6e8e7c7e424d
        $b4 = { 8b 46 10 8b 4e 14 8b 56 18 8b 5e 1c 89 06 8b 46 50 64 a3 00 00 00 00 89 5f 0c 89 57 08 89 4f 04 8b 06 89 07 89 f8 8d 65 f4 5e 5f 5b 5d c3 }
        // 16 instructions, picblockhash 0xb519d0a4974d8c04
        $b5 = { 55 89 e5 53 57 56 83 ec 18 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 00 e8 43 00 8d 45 e8 64 8b 15 00 00 00 00 89 55 e8 64 a3 00 00 00 00 8b 01 85 c0 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_70_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.70.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.70.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 16 instructions, picblockhash 0x757795d59da84942
        $b0 = { 89 e0 88 1c 24 8d 7c 24 01 89 54 24 10 8d 74 2e 02 66 c7 44 24 01 00 00 c6 44 24 03 00 89 44 24 08 8b 44 24 04 89 54 24 0c 8d 54 12 fe 89 54 24 14 8d 58 fe 89 5c 24 18 31 db eb ?? }
        // 16 instructions, picblockhash 0x6536bc02a75dba7a
        $b1 = { 55 89 e5 53 57 56 83 ec 20 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 80 c6 42 00 8b 45 08 8d 55 e8 64 8b 0d 00 00 00 00 89 4d e8 64 89 15 00 00 00 00 83 78 04 00 75 ?? }
        // 16 instructions, picblockhash 0x38f5e0d88ac947b0
        $b2 = { 55 89 e5 53 57 56 83 ec 20 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 70 c6 42 00 8b 55 08 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 83 7a 04 00 75 ?? }
        // 11 instructions, picblockhash 0xa0e8b25401c8f033
        $b3 = { 55 53 57 56 83 ec 24 89 ce 89 d0 e8 ?? ?? ?? ?? 59 83 7e 08 00 74 ?? }
        // 10 instructions, picblockhash 0xcaf3823339f21217
        $b4 = { c0 e2 04 83 c3 fe 83 c6 02 08 d0 88 07 8b 44 24 14 47 01 d8 8b 44 24 04 0f 84 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x1c96c869fe70212c
        $b5 = { 55 53 57 56 83 ec 58 8b 51 04 8b 71 10 29 f2 73 ?? }
    condition:
        3 of them
}

rule rustc_std_1_71_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.71.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.71.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 25 instructions, picblockhash 0xbf47a640450ef84d
        $b0 = { 55 53 57 56 89 ce 0f b6 09 89 d7 31 c0 89 ca 80 c2 fa 0f b6 da 43 80 fa 04 0f b6 17 0f 43 d8 88 d6 80 c6 fa 0f b6 ee 45 80 fe 04 0f 43 e8 39 eb e8 ?? ?? ?? ?? 5d 75 ?? }
        // 20 instructions, picblockhash 0xc0ec7fe06ac5af3f
        $b1 = { c1 ea 12 80 e2 07 80 ca f0 88 14 24 89 c2 c1 ea 0c 80 e2 3f 80 ca 80 88 54 24 01 89 c2 24 3f c1 ea 06 0c 80 80 e2 3f 80 ca 80 88 54 24 02 88 44 24 03 ba 04 00 00 00 83 39 00 75 ?? }
        // 17 instructions, picblockhash 0xa5a8689e4099fffc
        $b2 = { 55 89 e5 53 57 56 83 ec 24 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec b0 a8 42 00 8b 55 08 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 8d 4a 04 83 7a 04 00 75 ?? }
        // 16 instructions, picblockhash 0x534b3a8bce8c7588
        $b3 = { 55 89 e5 53 57 56 83 ec 28 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 50 a5 42 00 89 ca 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 80 7a 11 00 75 ?? }
        // 16 instructions, picblockhash 0x93d7fcede02d018a
        $b4 = { 55 53 57 56 83 ec 34 8b 44 24 4c 8b 70 14 8b 78 18 6a 0c 68 78 6f 44 00 56 ff 57 0c 83 c4 0c b3 01 84 c0 0f 85 ?? ?? ?? ?? }
        // 15 instructions, picblockhash 0x2d35bd633da12fd2
        $b5 = { c6 47 11 01 c7 45 f0 00 00 00 00 ba f5 ff ff ff 8b 07 01 c8 8d 4d c0 ff 75 bc 89 75 dc 56 50 e8 ?? ?? ?? ?? 83 c4 0c 0f b6 45 c0 3c 04 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_72_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.72.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.72.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 18 instructions, picblockhash 0x7b9acdec10e944d7
        $b0 = { 55 89 e5 53 57 56 83 e4 f8 83 ec 50 8b 45 0c 8b 70 14 8b 78 18 6a 0c 68 04 6f 44 00 56 ff 57 0c 83 c4 0c b3 01 84 c0 0f 85 ?? ?? ?? ?? }
        // 15 instructions, picblockhash 0x435d013533e22752
        $b1 = { c6 47 0c 01 c7 45 f0 00 00 00 00 ba f5 ff ff ff 8b 07 01 c8 8d 4d c0 ff 75 bc 89 75 dc 56 50 e8 ?? ?? ?? ?? 83 c4 0c 0f b6 45 c0 3c 04 75 ?? }
        // 13 instructions, picblockhash 0x72d0b6ea8d8b9b4a
        $b2 = { 8b 11 8b 41 04 8d 4c 24 38 89 54 24 34 52 51 ff 50 0c 83 c4 08 f3 0f 6f 44 24 38 66 0f 74 05 ?? ?? ?? ?? 66 0f d7 c0 3d ff ff 00 00 75 ?? }
        // 7 instructions, picblockhash 0x24c68dcd3937ab5d
        $b3 = { 8b 0c 24 8b 44 24 04 45 89 68 08 c7 41 0c 00 00 00 00 c7 41 08 00 00 00 00 e9 ?? ?? ?? ?? }
        // 6 instructions, picblockhash 0xbd07658dd2c8e67c
        $b4 = { 8b 4c 24 04 66 c7 44 24 28 02 00 c7 44 24 2c ad 6c 44 00 c7 44 24 30 03 00 00 00 8d 44 24 28 e9 ?? ?? ?? ?? }
        // 6 instructions, picblockhash 0xd1dc7f6cfb96cd25
        $b5 = { 8b 44 24 04 c7 40 0c a7 32 b8 d3 c7 40 08 f0 7e 4d 03 c7 40 04 d0 b8 3a 10 c7 00 d4 9a 08 f1 c3 }
    condition:
        3 of them
}

rule rustc_std_1_73_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.73.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.73.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 16 instructions, picblockhash 0x9dd3ec2607379290
        $b0 = { c6 47 0c 01 c7 45 f0 00 00 00 00 ba f5 ff ff ff 8b 07 01 c8 8d 4d bc ff 75 c4 89 75 dc 56 50 e8 ?? ?? ?? ?? 83 c4 0c 0f b6 45 bc 8b 75 c0 3c 04 74 ?? }
        // 10 instructions, picblockhash 0x470f3eff03717401
        $b1 = { 8b 7c 24 28 89 11 89 71 04 c7 41 10 00 00 00 00 89 79 08 89 41 0c 83 c4 18 5e 5f c3 }
        // 10 instructions, picblockhash 0x325b2c99128dcdc8
        $b2 = { 89 48 04 c7 00 00 00 00 00 8b 45 e8 64 a3 00 00 00 00 83 c4 48 5e 5f 5b 5d c3 }
        // 7 instructions, picblockhash 0xab805db92a16a87d
        $b3 = { 8b 5d bc 8b 7d d8 0f b6 c3 c6 47 0c 00 8b 04 85 a8 af 41 00 03 45 c8 ff e0 }
        // 7 instructions, picblockhash 0x06f03f5b91cc5aaa
        $b4 = { 8b 07 01 c1 56 51 50 e8 ?? ?? ?? ?? 83 c4 0c }
        // 7 instructions, picblockhash 0xf270f5fc5d708a26
        $b5 = { 57 56 83 ec 18 8b 44 24 2c 8b 74 24 24 39 c6 72 ?? }
    condition:
        3 of them
}

rule rustc_std_1_75_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.75.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.75.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 17 instructions, picblockhash 0x4ec186b3debc567d
        $b0 = { 55 89 e5 53 57 56 83 ec 30 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 80 7b 42 00 8b 55 08 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 8b 72 04 85 f6 75 ?? }
        // 9 instructions, picblockhash 0x404aa3ad99009713
        $b1 = { 8b 4c 24 20 50 8b 44 24 04 ff 74 30 fc ff 74 24 24 ff 51 0c 83 c4 0c 84 c0 0f 85 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0x8f601273a446d82a
        $b2 = { 8d 3c 2e 8d 44 24 08 50 ff 37 ff 57 04 83 c4 08 84 c0 75 ?? }
        // 6 instructions, picblockhash 0x5fb77cd52685d4a8
        $b3 = { 8b 44 24 04 c7 40 0c 80 d6 2f 9c c7 40 08 01 ab 7c 44 c7 40 04 4b 87 27 c8 c7 00 56 5b d4 fa c3 }
        // 6 instructions, picblockhash 0x2a5585b2b977b86e
        $b4 = { 8b 44 24 04 c7 40 0c f6 fe 6c 55 c7 40 08 59 3a f3 3b c7 40 04 e0 24 e0 2e c7 00 53 a3 1e 36 c3 }
        // 6 instructions, picblockhash 0xe3b5006fca909cae
        $b5 = { 8b 44 24 04 c7 40 0c 01 70 b7 b0 c7 40 08 46 98 5a d8 c7 40 04 36 66 e5 21 c7 00 91 43 ea 82 c3 }
    condition:
        3 of them
}

rule rustc_std_1_77_2_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.77.2 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.77.2"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 52 instructions, picblockhash 0x4ee6faaf5436211f
        $b0 = { 89 54 24 18 0f bd c7 ba 3f 00 00 00 89 74 24 1c c7 44 24 04 ff 07 00 00 c7 04 24 00 00 00 00 0f 45 d0 0f bd cd 83 f2 1f 83 f1 1f 83 c2 20 85 ed 0f 44 ca 31 c0 0f a5 fd d3 e7 f6 c1 20 89 4c 24 24 0f 45 ef 0f 45 f8 c1 e6 04 8b 9e 30 50 44 00 8b 8e 34 50 44 00 89 74 24 10 89 d8 89 4c 24 14 f7 e7 89 44 24 0c 89 c8 89 54 24 08 f7 e7 89 c6 89 d1 89 d8 03 74 24 08 83 d1 00 f7 e5 01 f0 89 d3 89 44 24 08 8b 44 24 14 11 cb 0f 92 c1 f7 e5 89 c6 0f b6 c1 01 de 89 f1 11 c2 f7 d1 f7 c1 ff 01 00 00 75 ?? }
        // 39 instructions, picblockhash 0xf211cc748015516d
        $b1 = { 8b 44 24 10 89 54 24 14 8d 80 30 50 44 00 8b 48 08 8b 58 0c 89 c8 89 5c 24 10 f7 e7 89 d8 89 54 24 20 f7 e7 89 c7 89 d3 89 c8 03 7c 24 20 83 d3 00 f7 e5 01 f8 8b 44 24 10 89 d1 11 d9 0f 92 c3 f7 e5 8b 6c 24 1c 01 c8 0f b6 cb 8b 5c 24 0c 11 ca 8b 4c 24 18 01 c3 8b 44 24 08 11 d0 8b 54 24 14 83 d6 00 89 f7 89 de 89 c3 83 d2 00 eb ?? }
        // 22 instructions, picblockhash 0x0c623f76fa6cf264
        $b2 = { 55 89 e5 53 57 56 81 ec 3c 04 00 00 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 70 75 42 00 89 4d d8 be 00 02 00 00 8d 45 e8 c7 45 e0 00 00 00 00 c7 45 dc 02 00 00 00 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 c7 45 c8 00 00 00 00 c7 45 cc 02 00 00 00 c7 45 d0 00 00 00 00 81 fe 01 02 00 00 73 ?? }
        // 18 instructions, picblockhash 0x7223cc82ed5103e7
        $b3 = { 89 d8 bb 3e 00 00 00 46 f7 e3 89 fa 89 75 08 89 ef 89 c5 89 d0 0f 90 c5 f7 e3 89 d3 01 eb 89 fd 0f 92 c2 08 ea 8b 54 24 04 75 ?? }
        // 17 instructions, picblockhash 0x39c6501cbc8e9e82
        $b4 = { 89 d0 b9 3e 00 00 00 46 f7 e1 89 75 08 89 e9 ba 3e 00 00 00 89 c5 89 f8 0f 90 44 24 03 f7 e2 01 ea 89 cd 8b 4c 24 04 0f 92 c7 0a 7c 24 03 75 ?? }
        // 17 instructions, picblockhash 0x61e7a4a5c686ae56
        $b5 = { 89 e8 89 d5 ba 3e 00 00 00 47 f7 e2 89 7e 08 ba 3e 00 00 00 89 c6 89 e8 0f 90 c5 f7 e2 89 d5 01 f5 8b 74 24 04 0f 92 c2 08 ea 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_78_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.78.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.78.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 55 instructions, picblockhash 0x91855a5d375e20a3
        $b0 = { 0f bd c3 ba 3f 00 00 00 89 74 24 10 89 7c 24 1c 0f 45 d0 0f bd cd 83 f2 1f 83 f1 1f 83 c2 20 85 ed 0f 44 ca 31 c0 0f a5 dd d3 e3 f6 c1 20 89 4c 24 18 0f 45 eb 0f 45 d8 8b 44 24 10 c1 e0 04 8b 88 98 4f 44 00 8b b0 9c 4f 44 00 89 44 24 08 89 c8 89 74 24 0c f7 e3 89 44 24 04 89 f0 89 14 24 89 ee f7 e3 89 74 24 14 89 c5 89 d7 89 c8 03 2c 24 83 d7 00 f7 e6 01 e8 89 d1 89 c5 8b 44 24 0c 11 f9 0f 92 04 24 f7 e6 0f b6 34 24 89 d7 89 c2 01 ca 89 d1 89 54 24 0c f7 d1 11 f7 f7 c1 ff 01 00 00 75 ?? }
        // 45 instructions, picblockhash 0x3c47e230889f2f56
        $b1 = { 83 7c 24 04 02 89 5c 24 04 8b 5c 24 10 83 1c 24 00 0f 92 c1 83 c3 04 83 d5 00 83 fb 1c 89 d3 83 dd 00 89 f5 0f 92 c5 83 e3 03 20 cd 83 fb 01 88 c1 8b 5c 24 04 0f 94 44 24 10 0f a5 d5 31 fd 89 d7 8a 64 24 10 d3 e7 33 7c 24 0c 20 ec 89 d1 09 ef 0f 94 c0 83 e1 fc 84 c4 0f 44 ca ba 00 00 00 00 89 cf 83 e7 01 01 cf b9 ff 07 00 00 83 d6 00 89 f0 25 00 00 c0 ff 83 f8 01 83 db ff 31 c0 81 c3 ff 03 00 00 81 fb fe 07 00 00 0f 87 ?? ?? ?? ?? }
        // 36 instructions, picblockhash 0x2daa471c03d05a6a
        $b2 = { 8b 44 24 08 8d 80 98 4f 44 00 8b 70 08 8b 48 0c 89 f0 89 0c 24 f7 e3 89 c8 89 54 24 08 f7 e3 89 eb 89 c5 89 d1 89 f0 03 6c 24 08 89 7c 24 08 8b 7c 24 14 83 d1 00 f7 e7 01 e8 8b 04 24 89 d6 11 ce 0f 92 c1 0f b6 c9 f7 e7 8b 7c 24 08 01 f0 8b 74 24 04 11 ca 01 c6 11 d3 83 54 24 0c 00 89 1c 24 83 d7 00 eb ?? }
        // 25 instructions, picblockhash 0x0abe26b69e1290a5
        $b3 = { 55 53 57 56 89 d7 0f b6 11 89 ce 31 c0 89 d1 80 c1 fa 0f b6 d9 43 80 f9 04 0f b6 0f 0f 43 d8 88 cd 80 c5 fa 0f b6 ed 45 80 fd 04 0f 43 e8 39 eb e8 ?? ?? ?? ?? 5d 75 ?? }
        // 22 instructions, picblockhash 0x0a9852d64ddf2625
        $b4 = { 55 89 e5 53 57 56 81 ec 4c 04 00 00 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 60 7d 42 00 89 4d d4 bf 00 02 00 00 8d 45 e8 c7 45 c8 00 00 00 00 c7 45 d0 02 00 00 00 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 c7 45 d8 00 00 00 00 c7 45 dc 02 00 00 00 c7 45 e0 00 00 00 00 81 ff 01 02 00 00 73 ?? }
        // 18 instructions, picblockhash 0x01e5a12a0a964a08
        $b5 = { 55 89 e5 53 57 56 83 ec 44 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 50 7e 42 00 8b 75 08 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 8b 7e 18 8b 07 85 c0 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_79_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.79.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.79.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 24 instructions, picblockhash 0x8a28036f7d9ab0a7
        $b0 = { 55 89 e5 83 ec 2c 8d 45 fc c7 45 d4 1c e0 43 00 c7 45 d8 01 00 00 00 c7 45 e4 00 00 00 00 c7 45 f4 00 00 00 00 c6 45 f8 00 8d 4d f4 8d 55 ec 89 45 dc 8d 45 d4 c7 45 e0 00 00 00 00 50 51 52 e8 ?? ?? ?? ?? 83 c4 0c 8b 4d ec 8b 55 f0 e8 ?? ?? ?? ?? b9 07 00 00 00 cd 29 }
        // 18 instructions, picblockhash 0x73e7dafdb3c6a939
        $b1 = { c1 ea 12 80 e2 07 80 ca f0 88 55 fc 89 ca c1 ea 0c 80 e2 3f 80 ca 80 88 55 fd 89 ca 80 e1 3f c1 ea 06 80 c9 80 80 e2 3f 80 ca 80 88 55 fe 88 4d ff b9 04 00 00 00 }
        // 18 instructions, picblockhash 0x63b120926e4943bc
        $b2 = { 55 89 e5 53 57 56 83 ec 30 8b 5d 14 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 40 6b 42 00 e8 ?? ?? ?? ?? 5e 8d 45 e8 64 8b 0d 00 00 00 00 85 db 89 4d e8 64 a3 00 00 00 00 0f 84 ?? ?? ?? ?? }
        // 16 instructions, picblockhash 0x4cc11f4a1a907125
        $b3 = { 8b 44 24 04 bf 01 00 00 00 8b 54 24 08 b9 03 00 00 00 89 c6 c1 ee 1f 85 c0 b8 a6 17 44 00 0f 48 f8 80 c3 fe 0f b6 c3 80 fb 03 0f 42 c8 0f b6 c1 03 14 85 34 dd 42 00 ff e2 }
        // 13 instructions, picblockhash 0x4e4b7778bbbabe7e
        $b4 = { ff 15 ?? ?? ?? ?? 8d 4d 80 51 68 80 23 42 00 50 ff d6 f2 0f 10 45 80 8b 4d 88 f2 0f 11 45 a4 89 4d ac 8b 45 a4 39 c1 75 ?? }
        // 11 instructions, picblockhash 0x1068c47ff898f7eb
        $b5 = { 80 c3 fe 8b 54 24 08 31 f6 b9 03 00 00 00 bf 01 00 00 00 0f b6 c3 80 fb 03 0f 42 c8 0f b6 c1 03 14 85 34 dd 42 00 ff e2 }
    condition:
        3 of them
}

rule rustc_std_1_80_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.80.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.80.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 45 instructions, picblockhash 0x88c159453ca93a3c
        $b0 = { 55 89 e5 53 57 56 83 ec 64 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 40 6a 42 00 8b 7d 08 89 4d dc 89 d6 e8 ?? ?? ?? ?? 5b 8d 55 90 64 a1 00 00 00 00 89 45 e8 8d 45 e8 64 a3 00 00 00 00 c7 45 90 90 ed 43 00 c7 45 94 04 00 00 00 c7 45 a0 00 00 00 00 8b 01 89 45 bc 8b 41 04 c7 45 c0 30 64 41 00 89 45 c4 8b 41 08 8b 4f 24 c7 45 c8 50 64 41 00 89 45 cc 8d 45 bc c7 45 d0 30 64 41 00 89 45 98 8d 45 a8 c7 45 9c 03 00 00 00 52 56 50 89 4d e0 ff d1 83 c4 0c 0f b6 45 a8 3c 04 74 ?? }
        // 10 instructions, picblockhash 0xda2eb516d9bac38a
        $b1 = { c7 45 f0 ff ff ff ff 8d 4d bc 89 f2 6a 00 57 e8 ?? ?? ?? ?? 83 c4 08 0f b6 45 bc 3c 04 0f 84 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x4cf6de0326daa740
        $b2 = { c7 45 f0 00 00 00 00 ff 75 d8 89 75 b0 89 5d b4 ff d0 8b 5d b4 8b 7d 08 8b 75 b0 83 c4 04 }
        // 9 instructions, picblockhash 0x2272214524bbed82
        $b3 = { 8b 45 c0 8b 08 89 45 d8 8b 40 04 89 45 e0 8b 00 89 4d dc 85 c0 0f 84 ?? ?? ?? ?? }
        // 9 instructions, picblockhash 0x635dafc93bfc3be3
        $b4 = { 55 89 e5 8b 45 08 c7 40 0c eb ce 5b da c7 40 08 88 b4 ec ee c7 40 04 d7 31 ff a0 c7 00 2f 7d bb 8c 5d c3 }
        // 9 instructions, picblockhash 0x01d14e690b37e00c
        $b5 = { 55 89 e5 8b 45 08 c7 40 0c 06 29 61 c5 c7 40 08 2c c0 b8 88 c7 40 04 c6 35 79 33 c7 00 a5 1a e3 aa 5d c3 }
    condition:
        3 of them
}

rule rustc_std_1_81_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.81.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.81.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 20 instructions, picblockhash 0xe855a5c9e7ce06ca
        $b0 = { 55 89 e5 53 57 56 83 ec 30 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec c0 81 42 00 89 4d dc e8 ?? ?? ?? ?? 5f 8d 45 e8 bb 02 00 00 00 be 03 00 00 00 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 a1 ?? ?? ?? ?? eb ?? }
        // 18 instructions, picblockhash 0xd1b5a4eacc720e1d
        $b1 = { 8d 45 f0 88 5d f0 89 cb 8d 4d f1 66 c7 45 f1 00 00 c6 45 f3 00 89 7d bc 89 45 e4 8d 42 fe 89 5d e8 89 5d c8 89 45 b8 8d 44 1b fe 31 db 89 45 c0 8b 45 c4 8d 74 06 02 eb ?? }
        // 17 instructions, picblockhash 0x18aaa07a7902d1b5
        $b2 = { 55 89 e5 53 57 56 83 ec 3c 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 80 80 42 00 8b 55 08 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 8b 3a 81 ff 00 00 00 80 75 ?? }
        // 17 instructions, picblockhash 0x6292b52189601b61
        $b3 = { 8d 78 01 8d 14 00 be 04 00 00 00 89 4d f0 39 fa 0f 47 fa 31 d2 81 ff 25 49 92 04 0f 92 c2 83 ff 05 0f 42 fe c1 e2 02 8d 1c ff 8d 1c 5b 01 fb 85 c0 74 ?? }
        // 16 instructions, picblockhash 0x837fa1999d93949b
        $b4 = { 8d 78 01 8d 14 00 be 04 00 00 00 89 4d ec 39 fa 0f 47 fa 31 d2 81 ff 00 00 00 08 0f 92 c2 83 ff 05 0f 42 fe c1 e2 02 89 fb c1 e3 04 85 c0 74 ?? }
        // 16 instructions, picblockhash 0x8cceccdb0e5c8f3e
        $b5 = { 55 89 e5 53 57 56 83 ec 34 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 90 80 42 00 8b 45 08 8d 55 e8 64 8b 0d 00 00 00 00 89 4d e8 64 89 15 00 00 00 00 81 38 00 00 00 80 75 ?? }
    condition:
        3 of them
}

rule rustc_std_1_82_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.82.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.82.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 27 instructions, picblockhash 0x55cefaabb7d30fcc
        $b0 = { 55 89 e5 53 57 56 83 e4 f8 81 ec b8 00 00 00 89 54 24 0c 89 4c 24 04 f2 0f 11 44 24 30 8b 4c 24 34 8b 54 24 30 89 ce 89 cf 89 0c 24 81 e1 ff ff 0f 00 c1 ee 14 0f a4 d7 01 8d 81 00 00 10 00 81 e6 ff 07 00 00 81 e7 ff ff 1f 00 85 f6 0f 44 c7 8d 3c 12 0f 45 fa 66 0f 2e c0 0f 8a ?? ?? ?? ?? }
        // 19 instructions, picblockhash 0xe0d1fbe1ab9a6747
        $b1 = { 0f b6 c3 80 fb 03 ba 03 00 00 00 b9 01 00 00 00 bf 37 25 44 00 0f 42 d0 8b 04 24 89 c6 c1 ee 1f 85 c0 b8 36 25 44 00 0f 48 c8 0f 48 f8 80 7c 24 0c 00 b8 01 00 00 00 0f 44 f9 0f 45 f0 80 fa 01 74 ?? }
        // 17 instructions, picblockhash 0x0bce4fef44dd0a85
        $b2 = { c1 ea 12 80 ca f0 88 55 f8 89 c2 c1 ea 0c 80 e2 3f 80 ca 80 88 55 f9 89 c2 24 3f c1 ea 06 0c 80 80 e2 3f 80 ca 80 88 55 fa ba 04 00 00 00 88 45 fb }
        // 14 instructions, picblockhash 0x01a26f98f0f8e9fb
        $b3 = { 8d 4c 24 38 89 7c 24 10 89 74 24 14 8d 54 24 10 89 4c 24 18 89 d9 89 44 24 1c e8 ?? ?? ?? ?? 8d 65 f4 5e 5f 5b 5d c3 }
        // 11 instructions, picblockhash 0x756c877b1c973d35
        $b4 = { 8d 5c 24 5c 48 41 66 c7 44 24 44 02 00 c7 44 24 48 d8 24 44 00 c7 44 24 4c 01 00 00 00 66 c7 44 24 50 02 00 89 4c 24 54 89 44 24 58 89 1c 24 b8 03 00 00 00 }
        // 10 instructions, picblockhash 0xed3aca6bf433cba9
        $b5 = { 89 bc 24 80 00 00 00 89 84 24 84 00 00 00 c7 84 24 8c 00 00 00 00 00 00 00 c7 84 24 88 00 00 00 01 00 00 00 89 8c 24 90 00 00 00 89 94 24 94 00 00 00 66 89 b4 24 98 00 00 00 88 9c 24 9a 00 00 00 80 c3 fe 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_84_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.84.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.84.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 33 instructions, picblockhash 0x20d11d81ce38a9a7
        $b0 = { 8b 45 e4 89 55 f0 89 75 d0 8d 88 70 60 44 00 8b 41 08 8b 49 0c 89 45 e4 f7 e7 89 c8 89 4d ec 89 55 d4 f7 e7 89 f7 89 c1 8b 45 e4 89 d6 03 4d d4 83 d6 00 f7 e7 01 c8 8b 45 ec 89 d7 11 f7 0f 92 c1 0f b6 c9 f7 65 d0 01 f8 11 ca 01 45 d8 11 55 e0 8b 55 f0 83 d3 00 83 d2 00 }
        // 12 instructions, picblockhash 0x2d38519908fa607c
        $b1 = { c7 45 f0 00 00 00 00 89 f1 89 fa 6a 02 6a 02 ff 75 e0 e8 ?? ?? ?? ?? 83 c4 0c 8b 75 18 8b 4e 04 8b 7e 08 eb ?? }
        // 11 instructions, picblockhash 0x6cf8c218a13fed10
        $b2 = { 8b 0c 24 83 e3 07 c1 e7 06 c1 e3 12 0f b6 41 03 83 c1 04 83 e0 3f 09 f8 09 c3 83 fb 39 77 ?? }
        // 10 instructions, picblockhash 0xa78207fd16da5a21
        $b3 = { 89 45 dc 8d 45 d8 8d 4d e4 ba 04 00 00 00 50 53 e8 ?? ?? ?? ?? 83 c4 08 83 7d e4 01 74 ?? }
        // 8 instructions, picblockhash 0xeb2bf578288ee3ba
        $b4 = { 8b 4f 04 8d 14 f6 8d 14 52 01 f2 89 4d d8 b9 04 00 00 00 89 55 e0 eb ?? }
        // 7 instructions, picblockhash 0xc831d887977b364a
        $b5 = { 8b 7c 24 08 0f a4 d6 04 c1 e2 04 09 da 09 c6 39 f9 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_85_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.85.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.85.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 31 instructions, picblockhash 0xc2077b505569ddcf
        $b0 = { 55 89 e5 57 56 83 ec 30 8b 32 8b 7a 04 8b 52 08 8b 45 08 c7 45 c8 10 25 44 00 c7 45 cc 04 00 00 00 c7 45 d8 00 00 00 00 89 75 e0 c7 45 e4 e0 7d 41 00 89 7d e8 c7 45 ec 00 7e 41 00 89 55 f0 8d 55 e0 c7 45 f4 e0 7d 41 00 89 55 d0 8d 55 c8 c7 45 d4 03 00 00 00 52 50 51 ff 55 0c 83 c4 3c 5e 5f 5d c3 }
        // 18 instructions, picblockhash 0xae15ed813c511d17
        $b1 = { 8d 45 f0 88 5d f0 8d 5d f1 89 7d c4 66 c7 45 f1 00 00 c6 45 f3 00 89 4d bc 89 45 e0 8d 42 fe 89 7d e4 89 45 b8 8d 44 3f fe 89 df 31 db 89 45 c0 8b 45 ec 8d 74 06 02 0f 1f 80 00 00 00 00 }
        // 15 instructions, picblockhash 0xbab1a326147df6c4
        $b2 = { 55 89 e5 53 57 56 83 ec 10 8b 45 08 8b 00 89 c1 89 45 e4 f7 d9 0f 48 c8 b8 0a 00 00 00 81 f9 10 27 00 00 0f 82 ?? ?? ?? ?? }
        // 14 instructions, picblockhash 0xb9dca6371a9c8a2f
        $b3 = { 8b 45 b8 89 31 89 7d ec 01 d8 89 41 04 0f b6 46 fe 8d 78 bf 8d 50 d0 83 e7 df 83 c7 0a 83 f8 3a 0f 43 d7 83 fa 0f 0f 87 ?? ?? ?? ?? }
        // 11 instructions, picblockhash 0xfdc02cf1a6ee8d33
        $b4 = { 8b 4d c0 c0 e2 04 83 c3 fe 83 c6 02 08 d0 8b 55 e8 88 07 47 01 d9 8b 4d bc 75 ?? }
        // 10 instructions, picblockhash 0x883a2c93a5113f93
        $b5 = { 89 55 dc 89 da 8d 5d d8 8d 4d e4 53 50 e8 ?? ?? ?? ?? 83 c4 08 83 7d e4 01 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_87_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.87.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.87.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 18 instructions, picblockhash 0xb2b32a7d8d86f704
        $b0 = { 89 75 f0 89 4d e0 8b 08 8b 70 04 8b 58 08 8b 40 0c 8b 7a 0c 89 55 e4 89 4d c4 89 75 c8 89 5d cc 89 45 ec 89 45 d0 8b 42 08 89 7d d4 a9 00 00 00 01 89 45 dc 75 ?? }
        // 16 instructions, picblockhash 0xc57717abc29eb626
        $b1 = { 8b 45 f0 0f b6 55 dc f2 0f 10 00 f2 0f 10 48 08 89 70 08 89 48 0c 89 c1 89 c6 f2 0f 11 4d d0 f2 0f 11 45 c8 e8 ?? ?? ?? ?? f2 0f 10 45 c8 f2 0f 10 4d d0 f2 0f 11 06 f2 0f 11 4e 08 eb ?? }
        // 11 instructions, picblockhash 0xd6430ff55fd7a53f
        $b2 = { 55 89 e5 53 57 56 83 ec 70 8b 31 8b 79 04 85 d2 89 55 8c 75 ?? }
        // 9 instructions, picblockhash 0x4c6e62f23b67ad0d
        $b3 = { 8b 45 e8 8b 4d f0 89 7d e0 29 f7 31 d2 c1 e8 1d 83 e0 03 03 0c 85 a0 1e 43 00 ff e1 }
        // 8 instructions, picblockhash 0xcca6e86256a3523a
        $b4 = { 8b 75 e4 8d 45 c4 8b 0e 8b 56 04 50 e8 ?? ?? ?? ?? 83 c4 04 e9 ?? ?? ?? ?? }
        // 8 instructions, picblockhash 0xd5e15923808f071c
        $b5 = { 8b 42 04 56 51 ff 32 ff 50 0c 83 c4 0c 84 c0 0f 85 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_91_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.91.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.91.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 52 instructions, picblockhash 0x80aa382b87413667
        $b0 = { 8b 5c 24 40 0f bd c7 be 3f 00 00 00 89 4c 24 14 89 54 24 24 0f 45 f0 83 f6 1f 83 c6 20 0f bd cb 83 f1 1f 85 db 0f 44 ce 31 c0 0f a5 fb d3 e7 f6 c1 20 89 4c 24 08 89 d1 0f 45 df 0f 45 f8 c1 e1 04 8b 81 58 58 44 00 89 4c 24 0c 89 44 24 10 f7 e7 89 44 24 18 8b 81 5c 58 44 00 89 14 24 89 44 24 04 f7 e7 89 c6 8b 44 24 10 03 34 24 83 d2 00 89 14 24 f7 e3 01 f0 89 d1 89 de 13 0c 24 89 44 24 10 8b 44 24 04 0f 92 04 24 f7 e3 89 c3 0f b6 04 24 01 cb 89 d9 f7 d1 11 c2 f7 c1 ff 01 00 00 75 ?? }
        // 49 instructions, picblockhash 0x02cb8c00d37a3f4d
        $b1 = { 83 7c 24 18 02 8b 74 24 38 89 d7 83 5c 24 10 00 0f 92 c1 83 c3 04 83 d6 00 83 fb 1c 83 de 00 89 c6 0f 92 c3 20 cb 89 c1 83 e1 03 83 f9 01 8b 4c 24 0c 0f 94 c7 0f a5 c7 d3 e6 88 fd 33 3c 24 33 74 24 04 20 dd 89 d3 09 fe 89 c7 0f 94 c1 83 e7 fc 81 e3 ff ff ff 00 84 cd 8b 4c 24 08 0f 44 f8 0f 44 da ba ff 07 00 00 89 fe 83 e6 01 01 fe bf 00 00 00 00 83 d3 00 89 d8 25 00 00 c0 ff 83 f8 01 83 d9 ff 31 c0 81 c1 ff 03 00 00 89 4c 24 08 81 f9 fe 07 00 00 8b 4c 24 14 0f 87 ?? ?? ?? ?? }
        // 33 instructions, picblockhash 0xa4a70515df3f2fbf
        $b2 = { 8b 44 24 0c 89 14 24 89 74 24 20 8d 88 f8 42 44 00 8b 81 68 15 00 00 8b 89 6c 15 00 00 89 44 24 0c f7 e7 89 c8 89 4c 24 04 89 54 24 1c f7 e7 89 f7 89 c1 8b 44 24 0c 89 d6 03 4c 24 1c 83 d6 00 f7 e7 01 c8 8b 44 24 04 89 d7 11 f7 0f 92 c1 0f b6 c9 f7 64 24 20 01 f8 11 ca 01 44 24 18 11 54 24 10 8b 14 24 83 d3 00 83 d2 00 }
        // 16 instructions, picblockhash 0x2ba9f9b75ed9888c
        $b3 = { 69 fb 6a 52 03 00 8b 44 24 04 89 d6 c1 ea 1f c1 ff 10 8d 4a 09 89 34 24 2b 7c 24 08 89 4c 24 0c 0f ad f0 8d 7c 17 3f 89 f2 d3 ea 81 ff 02 fc ff ff 89 7c 24 08 7d ?? }
        // 16 instructions, picblockhash 0x2af3a7ca71ea68d5
        $b4 = { 55 89 e5 53 57 56 83 ec 38 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 90 88 42 00 8d 45 e8 64 8b 15 00 00 00 00 89 55 e8 64 a3 00 00 00 00 31 c0 3b 01 71 ?? }
        // 15 instructions, picblockhash 0x701d7cd4380911cb
        $b5 = { 53 57 56 83 ec 28 8b 7c 24 3c 8b 5c 24 38 89 f8 89 de 0b 44 24 40 0f 94 c0 81 fa aa fe ff ff 83 de ff 0f 9c c4 08 c4 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_93_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.93.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.93.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 22 instructions, picblockhash 0x38355d6174250d63
        $b0 = { 55 89 e5 57 56 83 ec 0c 8b 01 89 ce 42 bf 04 00 00 00 8d 0c 00 39 ca 0f 46 d1 8d 4d ec 83 fa 05 0f 43 fa 89 c2 57 ff 76 04 e8 ?? ?? ?? ?? 83 c4 08 83 7d ec 01 75 ?? }
        // 9 instructions, picblockhash 0xc3418e61f9ad1ce2
        $b1 = { 80 e3 3f c1 e8 12 0c f0 80 cb 80 88 45 e0 88 5d e1 88 55 e2 88 4d e3 b8 04 00 00 00 }
        // 7 instructions, picblockhash 0x88e0a8f6a52536c2
        $b2 = { 80 e2 3f 89 df 89 c3 80 ca 80 c1 eb 0c 3d 00 00 01 00 73 ?? }
        // 6 instructions, picblockhash 0xef4a47b8ddbc7624
        $b3 = { 8b 44 24 04 c7 40 0c a0 50 01 d3 c7 40 08 2e 45 b8 16 c7 40 04 7b 01 31 60 c7 00 00 5a 79 fc c3 }
        // 6 instructions, picblockhash 0x18cb4385ed80a68b
        $b4 = { 8b 44 24 04 c7 40 0c 8a 0e c5 33 c7 40 08 c7 b7 1c 4a c7 40 04 37 db 3b 70 c7 00 4f 28 f9 f2 c3 }
        // 6 instructions, picblockhash 0x6a8521a502bcdb0b
        $b5 = { 0f b6 78 02 c1 e6 06 83 e7 3f 09 f7 80 fb f0 72 ?? }
    condition:
        3 of them
}

rule rustc_std_1_95_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.95.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.95.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 11 instructions, picblockhash 0x6587a611d3ffa922
        $b0 = { 31 db 39 d0 89 4d c4 89 45 c8 b8 64 13 44 00 0f 92 c3 89 5d ac bb 01 00 00 00 0f 42 d8 8b 45 ac 8d 04 80 }
        // 8 instructions, picblockhash 0x53816f81c63cb264
        $b1 = { 0f b6 54 39 03 83 e6 07 c1 e0 06 c1 e6 12 83 e2 3f 09 c2 09 f2 e9 ?? ?? ?? ?? }
        // 6 instructions, picblockhash 0xcf355959f4fa32b7
        $b2 = { 8b 44 24 04 c7 40 0c 9a 02 24 d2 c7 40 08 21 b4 22 6d c7 40 04 16 9a 47 5b c7 00 a8 c6 e2 2d c3 }
        // 6 instructions, picblockhash 0xb6abdfb3dbccc2a8
        $b3 = { 8b 44 24 04 c7 40 0c 88 a6 08 df c7 40 08 a3 71 a4 c2 c7 40 04 86 ee b9 9c c7 00 07 36 4b ff c3 }
        // 6 instructions, picblockhash 0x07c9edd0ee4695ce
        $b4 = { 8b 44 24 04 c7 40 0c 7d 7d 77 b0 c7 40 08 45 51 25 91 c7 40 04 8c 2e 4e 3b c7 00 72 a3 97 83 c3 }
        // 6 instructions, picblockhash 0xda4752e80856ff72
        $b5 = { 0f b6 44 39 02 c1 e3 06 83 e0 3f 09 d8 80 fa f0 0f 82 ?? ?? ?? ?? }
    condition:
        3 of them
}

rule rustc_std_1_97_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.97.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.97.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 27 instructions, picblockhash 0x93a39b86d6dd8713
        $b0 = { 55 89 e5 53 57 56 83 ec 2c 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 00 6f 42 00 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 c7 45 d0 00 00 00 00 c6 45 d4 00 c7 45 f0 00 00 00 00 8d 45 d0 8d 4d c8 6a 44 68 0c de 43 00 50 51 e8 ?? ?? ?? ?? 83 c4 10 0f b6 45 c8 3c ff 74 ?? }
        // 27 instructions, picblockhash 0xfd00e89df4c402d1
        $b1 = { 55 89 e5 53 57 56 83 ec 2c 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec f0 6e 42 00 8d 45 e8 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 c7 45 d0 00 00 00 00 c6 45 d4 00 c7 45 f0 00 00 00 00 8d 45 d0 8d 4d c8 6a 3c 68 d0 dd 43 00 50 51 e8 ?? ?? ?? ?? 83 c4 10 0f b6 45 c8 3c ff 74 ?? }
        // 22 instructions, picblockhash 0x59fadba6e9664b43
        $b2 = { 8d 46 20 89 4e 1c c7 46 10 00 00 00 00 89 5e 18 c6 46 14 00 8d 4e 10 8d 56 28 89 46 30 8d 46 18 c7 46 34 b0 34 42 00 89 46 38 8d 46 30 c7 46 3c 90 39 43 00 50 68 e5 dc 43 00 51 52 e8 ?? ?? ?? ?? 83 c4 10 0f b6 46 28 3c ff 74 ?? }
        // 20 instructions, picblockhash 0xc2ebaeb6a0388bb7
        $b3 = { c6 47 0c 01 c7 45 f0 00 00 00 00 ba f5 ff ff ff 8b 47 04 01 c8 8d 4d bc ff 75 c4 89 75 e0 56 50 e8 ?? ?? ?? ?? 83 c4 0c 80 7d bc 00 8b 55 c0 0f 94 c0 83 fa 06 0f 94 c1 20 c1 80 f9 01 0f 84 ?? ?? ?? ?? }
        // 12 instructions, picblockhash 0x4ceacbd1bfa08166
        $b4 = { c7 45 f0 ff ff ff ff 89 d9 ba f5 ff ff ff 56 89 45 e0 50 ff 75 c4 e8 ?? ?? ?? ?? 83 c4 0c 0f b6 45 d0 3d ff 00 00 00 74 ?? }
        // 11 instructions, picblockhash 0x509cb743a781ab1f
        $b5 = { c7 45 f0 ff ff ff ff 89 d9 ba f4 ff ff ff ff 75 0c 57 ff 75 cc e8 ?? ?? ?? ?? 83 c4 0c 0f b6 45 d4 3d ff 00 00 00 74 ?? }
    condition:
        3 of them
}

rule rustc_std_1_98_1_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.98.1 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.98.1"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
    strings:
        // 16 instructions, picblockhash 0xe0493530127836b2
        $b0 = { 55 89 e5 53 57 56 83 ec 2c 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec 70 66 42 00 8d 45 e8 64 8b 15 00 00 00 00 89 55 e8 64 a3 00 00 00 00 0f b6 41 04 85 c0 74 ?? }
        // 10 instructions, picblockhash 0x1628d666c65d964d
        $b1 = { 8b 55 e0 8b 4d d0 8b 42 08 89 0c f0 c7 44 f0 04 f0 79 41 00 46 89 72 0c ff 02 c6 41 04 00 eb ?? }
        // 8 instructions, picblockhash 0x4b86d1836f104d24
        $b2 = { 8d 46 08 89 56 04 c7 46 0c 00 00 00 00 c7 46 08 00 00 00 00 50 ff 15 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? }
        // 7 instructions, picblockhash 0x08b1126922aa636d
        $b3 = { 56 8b 4c 24 08 e8 ?? ?? ?? ?? 5a b0 01 81 f9 60 04 00 00 7f ?? }
        // 6 instructions, picblockhash 0x08abe97ae1c08d24
        $b4 = { 8b 44 24 04 c7 40 0c ad ad bf 60 c7 40 08 03 2e 1f 4f c7 40 04 23 42 44 be c7 00 5f 23 22 0f c3 }
        // 6 instructions, picblockhash 0xdfd0cb7519119389
        $b5 = { 8b 44 24 04 c7 40 0c 47 cb bd 85 c7 40 08 a8 1a de 9f c7 40 04 d0 d4 37 52 c7 00 6c c4 01 e2 c3 }
    condition:
        3 of them
}

rule rustc_std_1_99_0_i686_pc_windows_msvc
{
    meta:
        author = "Daniel Plohmann"
        reference = "https://github.com/familiary/matchplate"
        description = "std basic blocks unique to rustc 1.99.0 among the swept versions, present in every profile cell"
        target = "i686-pc-windows-msvc"
        rustc_version = "1.99.0"
        source = "matchplate, MCRIT unique-blocks"
        covers_required = "6"
        min_instructions = "6"
        validated = "re-mined 2026-10-12 against 1.39.0-1.99.0: 0 of 4000 non-Rust; 9 Malpedia samples, 8 correct (tetra_loader also fires its second std's 1.75); 19 msvc QA 18 correct, 0 wrong"
        provisional = "true"
        provisional_reason = "newest version in the sweep: no newer release to test uniqueness against"
    strings:
        // 52 instructions, picblockhash 0x9c7d98e48b16684c
        $b0 = { 8b 5c 24 3c 89 4c 24 0c 0f bd cf be 3f 00 00 00 89 54 24 14 0f 45 f1 83 f6 1f 83 c6 20 0f bd cb 83 f1 1f 85 db 0f 44 ce 0f a5 fb d3 e7 f6 c1 20 89 4c 24 1c 89 d1 0f 45 df 0f 45 f8 c1 e1 04 8b 81 f8 4b 44 00 89 4c 24 18 89 44 24 08 f7 e7 89 44 24 10 8b 81 fc 4b 44 00 89 14 24 89 44 24 04 f7 e7 89 c6 8b 44 24 08 03 34 24 83 d2 00 89 14 24 f7 e3 01 f0 89 d1 89 de 13 0c 24 89 44 24 08 8b 44 24 04 0f 92 04 24 f7 e3 89 c3 0f b6 04 24 01 cb 89 d9 f7 d1 11 c2 f7 c1 ff 01 00 00 89 54 24 04 75 ?? }
        // 50 instructions, picblockhash 0x770b46d2f71e694d
        $b1 = { 55 89 e5 53 57 56 83 ec 18 89 65 e4 c7 45 f0 ff ff ff ff c7 45 ec c0 6b 42 00 8b 55 08 8d 45 e8 8b 5d 10 64 8b 0d 00 00 00 00 89 4d e8 64 a3 00 00 00 00 b8 00 00 00 00 8b 72 08 8b 56 08 8b 7e 04 8b 4e 0c 39 d7 89 4d dc 89 55 e0 19 c8 89 d0 0f 42 c7 f7 d9 b9 00 00 00 00 19 c9 09 d1 29 cf b9 00 00 00 00 0f 42 f9 8b 4d 0c 39 df 0f 42 df 03 06 53 51 50 e8 ?? ?? ?? ?? 31 c0 83 c4 0c 03 5d e0 8b 4d dc 83 d1 00 3b 7d 10 89 5e 08 89 4e 0c 73 ?? }
        // 44 instructions, picblockhash 0x7d65e07d630e1f75
        $b2 = { 89 34 24 83 44 24 14 04 8b 74 24 34 89 54 24 04 89 fa 83 d6 00 0f a5 da 89 74 24 1c 89 de 31 c2 89 d8 d3 e6 83 e0 03 89 d9 33 34 24 83 f0 01 83 e1 fc 09 c6 89 f8 25 ff ff ff 00 09 d6 0f 45 c7 0f 45 cb 83 7c 24 10 02 83 5c 24 08 00 0f 43 cb 0f 43 c7 83 7c 24 14 1c 83 5c 24 1c 00 0f 43 cb 0f 43 c7 89 ce 83 e6 01 01 ce 8b 4c 24 04 83 d0 00 31 db a9 00 00 c0 ff 0f 95 c3 89 da 8d 9c 0b ff 03 00 00 8b 4c 24 0c 81 fb fe 07 00 00 0f 87 ?? ?? ?? ?? }
        // 41 instructions, picblockhash 0x8426a7814897c081
        $b3 = { 8b 44 24 18 89 74 24 20 89 1c 24 8d 80 98 36 44 00 8b b0 68 15 00 00 8b 88 6c 15 00 00 89 f0 89 4c 24 18 f7 e7 89 c8 89 d3 f7 e7 89 c1 89 d7 89 f0 01 d9 8b 5c 24 20 83 d7 00 f7 e3 01 c8 8b 44 24 18 89 d6 11 fe 8b 7c 24 10 0f 92 c1 0f b6 c9 f7 e3 8b 1c 24 01 f0 8b 74 24 34 11 ca 8b 4c 24 08 01 c7 8b 44 24 04 11 d1 83 d3 00 89 ca 89 f1 83 d0 00 89 c6 eb ?? }
        // 37 instructions, picblockhash 0x1dfe295a8e2237ad
        $b4 = { 8b 7e 08 31 db b8 00 00 00 00 8b 57 08 8b 77 04 8b 4f 0c 39 d6 89 4d d4 89 55 d8 19 c8 89 d0 0f 42 c6 f7 d9 b9 00 00 00 00 19 c9 09 d1 29 ce 8d 4d e0 0f 42 f3 8b 5d dc 39 de 89 5d dc 0f 42 de 03 07 53 51 50 e8 ?? ?? ?? ?? 31 c0 83 c4 0c 03 5d d8 8b 4d d4 83 d1 00 3b 75 dc 89 5f 08 89 4f 0c 73 ?? }
        // 20 instructions, picblockhash 0x0ad9bdda8a1a4a0d
        $b5 = { b0 02 28 d0 89 c1 0f ad fb d3 ef 31 c9 a8 20 0f 45 df 0f 44 cf 89 de 83 e6 01 01 de 83 d1 00 31 db 89 c8 0f ac ce 01 d1 e8 f7 c1 00 00 e0 ff 0f 95 c3 e9 ?? ?? ?? ?? }
    condition:
        3 of them
}
