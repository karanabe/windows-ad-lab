# Windows AD Lab documentation

**[Quick start](https://ad-lab.foundation2.dev/setup/quick-start/) · [クイックスタート](https://ad-lab.foundation2.dev/ja/setup/quick-start/)**

Follow the five steps in the [English guide](https://ad-lab.foundation2.dev/) to build DC01.

[日本語ガイド](https://ad-lab.foundation2.dev/ja/)のクイックスタートでは、5 ステップで DC01 を構築できます。

## Detailed guides / 詳細ガイド

| English | 日本語 |
| --- | --- |
| [PowerShell Direct](https://ad-lab.foundation2.dev/setup/powershell-direct/) | [PowerShell Direct で DC01 に接続](https://ad-lab.foundation2.dev/ja/setup/powershell-direct/) |
| [Host validation and logs](https://ad-lab.foundation2.dev/verification/logs/) | [ホストの検証とログ](https://ad-lab.foundation2.dev/ja/verification/logs/) |
| [Guest logs and validation JSON](https://ad-lab.foundation2.dev/verification/guest-logs/) | [ゲストのログと検証 JSON](https://ad-lab.foundation2.dev/ja/verification/guest-logs/) |
| [Host requirements and WSL2 setup](https://ad-lab.foundation2.dev/setup/wsl2/) | [ホストの要件と WSL2 の設定](https://ad-lab.foundation2.dev/ja/setup/wsl2/) |
| [Install Windows Server 2025](https://ad-lab.foundation2.dev/setup/windows-server/) | [Windows Server 2025 のインストール](https://ad-lab.foundation2.dev/ja/setup/windows-server/) |
| [Build Active Directory and AD CS](https://ad-lab.foundation2.dev/setup/active-directory/) | [Active Directory と認証局の構築](https://ad-lab.foundation2.dev/ja/setup/active-directory/) |
| [Checkpoint 06 directory layout](https://ad-lab.foundation2.dev/setup/baseline/) | [06 時点のユーザーとグループ](https://ad-lab.foundation2.dev/ja/setup/baseline/) |
| [Check audit events](https://ad-lab.foundation2.dev/verification/events/) | [監査イベントの確認](https://ad-lab.foundation2.dev/ja/verification/events/) |
| [Retry and recovery](https://ad-lab.foundation2.dev/verification/recovery/) | [再実行と復旧](https://ad-lab.foundation2.dev/ja/verification/recovery/) |
| [Debian networking and Sidereal](https://ad-lab.foundation2.dev/clients/debian-client-network/) | [Debian の接続と Sidereal](https://ad-lab.foundation2.dev/ja/clients/debian-client-network/) |
| [Kerberos and LDAP](https://ad-lab.foundation2.dev/clients/ldap/) | [Kerberos と LDAP](https://ad-lab.foundation2.dev/ja/clients/ldap/) |
| [Install, validate and restore](https://ad-lab.foundation2.dev/scenarios/usage/) | [シナリオの導入・検証・復元](https://ad-lab.foundation2.dev/ja/scenarios/usage/) |
| [Add or update a scenario](https://ad-lab.foundation2.dev/scenarios/adding/) | [シナリオの新規追加と更新](https://ad-lab.foundation2.dev/ja/scenarios/adding/) |

## Preview the documentation site / サイトをローカルで確認する

The site uses [Ridgeline](https://github.com/karanabe/astro-theme-ridgeline) and Astro Starlight. English is served at `/` and Japanese at `/ja/`.

Run from the repository root with Node.js 22.12+ and pnpm. The website runs independently of Hyper-V.

リポジトリ直下で Node.js 22.12 以降と pnpm を使います。サイトの閲覧に VM の起動は不要です。

```sh
cd docs
pnpm install --frozen-lockfile
pnpm dev
```

Use the URL in the terminal. The default pages are [English](http://localhost:4321/) and [日本語](http://localhost:4321/ja/). Stop the development server and preview the production build to try full-text search.

ターミナルに表示された URL の末尾に `/ja/` を付けると日本語版が開きます。全文検索を試すには開発サーバーを終了し、ビルド結果をプレビューします。

```sh
pnpm test
pnpm preview
```

Run `pnpm build` to build without the tests. The static output is in `docs/dist/`. Set `SITE_URL` to the public origin when publishing at the root of a domain. Omitting it skips sitemap generation.

Edit the paired pages in `src/content/docs/` and `src/content/docs/ja/`. Link to other guides with relative Markdown paths such as `./wsl2.md`. The build converts them to localized site routes.

The template assets and styles are adapted from Ridgeline [aff3d7e](https://github.com/karanabe/astro-theme-ridgeline/tree/aff3d7e35061b77ecbb685596d52a3438297f6c0) under the [MIT license](../LICENSE).
