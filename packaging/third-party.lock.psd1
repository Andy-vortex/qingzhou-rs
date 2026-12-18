# 随安装包分发的第三方文件：版本、来源与 SHA-256。
#
# build.ps1 只认这里写明的文件：校验值对不上、或者某一项还是占位值（以 REPLACE- 开头），构建就停。
# 更新步骤见 packaging\README.md 的“sing-box 的来源与合规”和“规则文件”两节。
# 校验值一律写 64 位十六进制小写。
@{
    SingBox = @{
        # 上游正式发布的版本号，不带 v。必须是 1.14.x（服务只按 1.14 的配置格式生成配置）。
        Version          = '1.14.2'
        # 上游发布页（https://github.com/SagerNet/sing-box/releases）里 Windows x64 的压缩包文件名，
        # 形如 sing-box-<版本>-windows-amd64.zip。
        Archive          = 'sing-box-1.14.2-windows-amd64.zip'
        # 该压缩包的 SHA-256：取自发布页该文件旁显示的 sha256 摘要，并在本机用
        # Get-FileHash 复核一致后填写。
        ArchiveSha256    = 'c2d8bfff918755808781dfdeeb8581b6c91eb3a243d9a7b55483cfc0c0684d32'
        # 压缩包内 sing-box.exe 的 SHA-256（解压后计算）。构建时再核对一次，
        # 并写入随包的 SING-BOX-NOTICE.txt，便于用户对照。
        ExeSha256        = '7bbef1dea9189ee12799ae834ea4b4658355da25c47a21ad8804904c0ccd9410'
        # 同一版本的完整对应源码包：在发布标签的源码上执行 go mod vendor 之后打的包（含依赖源码），
        # 做法见 packaging\README.md 的“完整对应源码包的做法”。与安装包放在同一发布页。
        SourceArchive    = 'sing-box-1.14.2-src-vendored.tar.gz'
        SourceSha256     = '0758045d4c40b66bca5a085a86bf78a94193d98016dc5a3d3c4b54e2fddbb47a'
        # 上游仓库与对应的发布标签，写进说明文件。
        Repository       = 'https://github.com/SagerNet/sing-box'
        Tag              = 'v1.14.2'
        License          = 'GPL-3.0-or-later'
        # 上游发布压缩包里的 LICENSE 文件（版权声明、GPL 授权声明和上游附加的名称使用条款）的 SHA-256。
        # 取的是发布压缩包里的那一份（1.14.2 是 CRLF 换行、808 字节）；同一标签下仓库根目录的 LICENSE 是 LF 换行，
        # 校验值不同，不能拿来算这个值。压缩包里不带 LICENSE 时，用 build.ps1 的 -SingBoxLicenseFile
        # 传入的文件必须与这个校验值一致（注意换行符）。
        LicenseSha256    = 'bb3805862b583aee73ad6f7805ec634747a37257a637a3069857843f05ea589c'
    }

    # GPL 第 3 版许可证全文（自由软件基金会发布的纯文本 gpl-3.0.txt）。
    # sing-box 仓库的 LICENSE 只是授权声明，不含条款全文，所以全文单独随包附带。
    GplText = @{
        File   = 'gpl-3.0.txt'
        Sha256 = '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986'
    }

    # 自带的两个规则文件，来自 SagerNet 的 sing-geoip 与 sing-geosite 仓库的 rule-set 分支
    # （与 crates\qz-net\src\rules.rs 里在线更新用的来源相同）。
    # Commit 填取文件时 rule-set 分支的提交号，便于以后追溯；License 填该仓库在此提交时的许可证。
    Rules = @(
        @{
            File       = 'geoip-cn.srs'
            Repository = 'https://github.com/SagerNet/sing-geoip'
            Branch     = 'rule-set'
            Commit     = 'c948ee42f8a031c96bda72b172dc97a9906083d5'
            Sha256     = 'd6e50145ad38551756968453daa4477a4b8446870db93d4720fe1a2e5a390592'
            License    = 'GPL-3.0-or-later'
        },
        @{
            File       = 'geosite-cn.srs'
            Repository = 'https://github.com/SagerNet/sing-geosite'
            Branch     = 'rule-set'
            Commit     = 'e84d8dfb9b64a0163b939ad941d003449e069c05'
            Sha256     = '7a626a3ba70c7b601dbc7b0797d3d5f72f04f4e163af6d1986cbd025bd5e9f6e'
            License    = 'GPL-3.0-or-later'
        }
    )
}
