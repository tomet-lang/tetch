<!-- Generated from tmtroot/readme.tmt. Edit that, then `tomet-convert .`. -->

# tetch

`tomet` エコシステムの他ツール（`tomet`・`fs-catasto`・`twrit` 等）を pure に保つための隔離層 CLI。

`.tmt` や `.ctmt` 文書に書かれた `$cache.command(...)` を収集し、外部コマンドを実行してキャッシュファイル（`.cache.ctmt`）へ書き出します。`tomet` 側はコマンドを一切実行せず、書き出されたキャッシュを純粋に読み込みます。

## 特徴

- **純粋性の分離**: 文書側にはツール名 `tetch` を書かず、汎用キャッシュ式 `$cache.command("...")` を記述。`tomet` はキャッシュを読むだけに徹します。
- **1コマンド1ファイル**: `<cache_dir>/command/<sha256>.cache.ctmt` として `cotomet` 形式で保存。既定（リポジトリ内）と `local: true`（ローカル限定）を選択可能。
- **`inputs` によるドリフト検知**: `inputs: (...)` に指定したファイルの SHA-256 を記録し、`tetch check` がコマンドを再実行せずに `stale` を検知。
- **信頼境界**: マシンローカルな `$XDG_DATA_HOME/tetch/trust.json` でコマンド単位の実行承認を管理。未承認コマンドは実行しません。
- **`sisho` 連携**: `sisho check` に組み込める終了コード体系（`0` OK / `1` 失敗 / `2` エラー / `126` 未承認）と `--json` / `--version` を備えます。

## 使い方

```bash
# キャッシュの整合性・ドリフトを検証（コマンドは実行しない）
tetch check .

# コマンドの実行を承認し、キャッシュを生成・更新
tetch allow .
tetch sync .

# 全コマンドとキャッシュ状態を確認
tetch list .

# 参照されなくなったキャッシュを削除
tetch clean .
```

詳細は設計メモ（[tmtroot/dev/design.tmt](tmtroot/dev/design.tmt)）を参照。

