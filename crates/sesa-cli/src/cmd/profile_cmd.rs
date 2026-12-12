//! `sesa profile ...`

use super::print_json;
use crate::cli::ProfileCmd;
use crate::ctx::{Ctx, EXIT_OK, Res};
use crate::profile::{self, Profile};

pub fn run(ctx: &Ctx, cmd: ProfileCmd) -> Res<u8> {
    let dir = ctx.config_dir();
    match cmd {
        ProfileCmd::Save {
            name,
            item,
            map,
            reason,
        } => {
            let path = profile::save(&dir, &name, &Profile { item, map, reason })?;
            if ctx.json {
                return print_json(&serde_json::json!({"saved": name, "path": path}));
            }
            println!("saved profile `{name}` ({})", path.display());
        }
        ProfileCmd::List => {
            let names = profile::list(&dir);
            if ctx.json {
                return print_json(&names);
            }
            if names.is_empty() {
                println!("no profiles in {}", profile::dir(&dir).display());
            }
            for n in names {
                println!("{n}");
            }
        }
        ProfileCmd::Show { name } => {
            let p = profile::load(&dir, &name)?;
            if ctx.json {
                return print_json(&p);
            }
            print!("{}", p.to_toml()?);
        }
        ProfileCmd::Remove { name } => {
            profile::remove(&dir, &name)?;
            if ctx.json {
                return print_json(&serde_json::json!({"removed": name}));
            }
            println!("removed profile `{name}`");
        }
    }
    Ok(EXIT_OK)
}
