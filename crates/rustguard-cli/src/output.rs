use serde::Serialize;
use tabled::Tabled;

/// Format tabular or JSON CLI output cleanly.
pub fn print_json<T: Serialize>(value: &T) -> crate::error::CliResult<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Print a slice of `Tabled` rows.
pub fn print_table<T: Tabled>(rows: Vec<T>) {
    let table = tabled::Table::new(rows);
    println!("{}", table);
}
