<h1 align="center">Windows Active Directory Lab</h1>

[English](README.md) · [ガイド一覧](https://ad-lab.foundation2.dev/ja/)

Hyper-V に Windows Server 2025 の VM `DC01` を作り、Active Directory、DNS、監査、認証局を構築する隔離ラボです。学習・検証専用です。

## 初めて構築する場合

**[クイックスタート](https://ad-lab.foundation2.dev/ja/setup/quick-start/)** は、管理者として開いた Windows Terminal の WSL2 タブで `pwsh.exe` を起動するところから始まります。5 ステップでチェックポイント `06-ADCS-HTTP-CDP` まで作成します。

- [ホストの要件と WSL2 の設定](https://ad-lab.foundation2.dev/ja/setup/wsl2/)
- [PowerShell Direct で DC01 に接続](https://ad-lab.foundation2.dev/ja/setup/powershell-direct/)
- [完成時のドメイン、ユーザー、グループ](https://ad-lab.foundation2.dev/ja/setup/baseline/)
- [ホストの検証とログ](https://ad-lab.foundation2.dev/ja/verification/logs/) · [ゲストのログと検証 JSON](https://ad-lab.foundation2.dev/ja/verification/guest-logs/)

Windows Update 後は `DC01` をプライベートスイッチに隔離します。ドメインコントローラーと認証局が同居し、新規ユーザーは共通の初期パスワードを使います。チェックポイントはバックアップにはなりません。

## 構築後の操作（任意）

- [リポジトリの更新とラボの復旧](https://ad-lab.foundation2.dev/ja/verification/recovery/)
- [シナリオの導入・検証・復元](https://ad-lab.foundation2.dev/ja/scenarios/usage/) · [シナリオ一覧](scenarios/README.ja.md)
- [新規シナリオの追加](https://ad-lab.foundation2.dev/ja/scenarios/adding/) · [開発者向け手順](CONTRIBUTING.ja.md)

## License

このプロジェクトは [MIT License](LICENSE) で公開されています。
