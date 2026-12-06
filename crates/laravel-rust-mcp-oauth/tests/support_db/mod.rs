use std::future::Future;

use laravel::config::database::{ConnectionConfig, Endpoint};
use laravel::db;
use laravel::testing::MakesConsoleRequests;
use laravel::{Application, foundation::ApplicationBuilder};

pub(super) const TABLES: [&str; 5] = [
    "mcp_oauth_clients",
    "mcp_grants",
    "mcp_authorization_requests",
    "mcp_authorization_codes",
    "mcp_tokens",
];

pub(super) enum Backend {
    Sqlite,
    #[cfg(feature = "postgres")]
    Postgres,
    #[cfg(feature = "mysql")]
    Mysql,
}

impl Backend {
    fn url_variable(&self) -> Option<&'static str> {
        match self {
            Self::Sqlite => None,
            #[cfg(feature = "postgres")]
            Self::Postgres => Some("TEST_POSTGRES_URL"),
            #[cfg(feature = "mysql")]
            Self::Mysql => Some("TEST_MYSQL_URL"),
        }
    }

    fn sqlite_url(directory: &tempfile::TempDir, name: &str) -> String {
        format!(
            "sqlite://{}?mode=rwc&journal_mode=wal",
            directory.path().join(name).display()
        )
    }

    fn reader_url(&self, writer: &str) -> String {
        let mut reader = url::Url::parse(writer).expect("a valid test database URL");
        match self {
            Self::Sqlite => {
                reader.path_segments_mut().unwrap().pop().push("reader.sqlite");
            }
            // Use the same server with a namespace that cannot see the writer tables.
            #[cfg(feature = "postgres")]
            Self::Postgres => {
                reader
                    .query_pairs_mut()
                    .append_pair("options", "-c search_path=pg_catalog");
            }
            #[cfg(feature = "mysql")]
            Self::Mysql => reader.set_path("/"),
        }
        reader.into()
    }

    pub(super) async fn run<F>(
        self,
        builder: ApplicationBuilder,
        split_reads: bool,
        test: impl FnOnce(Application) -> F + Send + 'static,
    ) where
        F: Future<Output = ()> + Send + 'static,
    {
        let directory = tempfile::tempdir().unwrap();
        let (writer, _lock) = if let Some(variable) = self.url_variable() {
            let Ok(writer) = std::env::var(variable) else {
                eprintln!("Skipping storage test: {variable} is unset. Supply a disposable database URL.");
                return;
            };
            // The migration ledger has a fixed name. Only one test at a time can own it.
            static SERVER_DATABASE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
            (writer, Some(SERVER_DATABASE.lock().await))
        } else {
            (Self::sqlite_url(&directory, "writer.sqlite"), None)
        };
        let mut connection = ConnectionConfig::new(writer.clone());
        connection.max_connections = 4;
        if split_reads {
            connection.read = Some(Endpoint::new(self.reader_url(&writer)));
            connection.write = Some(Endpoint::new(writer));
            connection.sticky = false;
        }
        let app = builder
            .with_config(move |config, _| {
                config.database.default = "integration".to_owned();
                config
                    .database
                    .connections
                    .insert("integration".to_owned(), connection);
            })
            .create();
        let owned_tables = TABLES
            .into_iter()
            .rev()
            .chain(["migrations", "writer_only_users"]);
        app.scope(async || {
            let connection = db::default_connection().unwrap();
            for table in owned_tables.clone() {
                assert!(
                    !connection.schema().has_table(table).await.unwrap(),
                    "storage tests need a disposable database without {table}"
                );
            }
        })
        .await;

        // Await a task so an assertion panic still lets the database owner clean up.
        let result = tokio::spawn({
            let app = app.clone();
            async move {
                app.command("migrate --force").await.assert_successful();
                test(app).await;
            }
        })
        .await;

        app.scope(async || {
            let connection = db::default_connection().unwrap();
            for table in owned_tables {
                connection.schema().drop_if_exists(table).await.unwrap();
            }
        })
        .await;
        if let Err(failure) = result {
            std::panic::resume_unwind(failure.into_panic());
        }
    }
}
