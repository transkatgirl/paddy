use crate::cli::ContactsCmd;
use crate::store::{Card, Contact, KeyKind, Name};
use crate::ui;
use anyhow::{Result, bail};

pub fn run(cmd: ContactsCmd) -> Result<()> {
    match cmd {
        ContactsCmd::List => list(),
        ContactsCmd::Info { username } => info(&username),
        ContactsCmd::Edit { username } => edit(&username),
        ContactsCmd::Add { username } => add(username),
        ContactsCmd::Delete { username, yes } => delete(&username, yes),
        ContactsCmd::Rename { old, new } => rename(&old, &new),
    }
}

fn key_counts(contact: &Contact) -> Result<(usize, usize)> {
    Ok((
        contact.list_keys(KeyKind::Send)?.len(),
        contact.list_keys(KeyKind::Recv)?.len(),
    ))
}

fn load_card_or_warn(contact: &Contact) -> Card {
    contact.load_card().unwrap_or_else(|e| {
        ui::warn(format!("{e:#}"));
        Card::default()
    })
}

fn list() -> Result<()> {
    let contacts = Contact::list_all()?;
    if contacts.is_empty() {
        eprintln!("no contacts yet (add one with `paddy contacts add`)");
        return Ok(());
    }

    // The description gets no column.
    let [name, aka, pronouns, _] = Card::STANDARD_FIELDS;
    let mut rows = vec![[
        "USERNAME".to_string(),
        name.to_uppercase(),
        aka.to_uppercase(),
        pronouns.to_uppercase(),
        "SENDING".to_string(),
        "RECEIVING".to_string(),
    ]];
    for contact in &contacts {
        let card = load_card_or_warn(contact);
        let (send, recv) = key_counts(contact)?;
        let cell = |field: &str| {
            card.get(field)
                .as_deref()
                .map(|s| s.lines().next().unwrap_or("").trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("-")
                .to_string()
        };
        rows.push([
            contact.name.to_string(),
            cell(name),
            cell(aka),
            cell(pronouns),
            send.to_string(),
            recv.to_string(),
        ]);
    }

    for line in ui::table(&rows, "  ", &[]) {
        println!("{line}");
    }
    Ok(())
}

fn info(username: &Name) -> Result<()> {
    let contact = Contact::open(username)?;
    let card = contact.load_card()?;
    let (send, recv) = key_counts(&contact)?;

    let mut fields = vec![("Username", contact.name.to_string())];
    let on_card = card.fields().into_iter();
    fields.extend(on_card.filter(|(_, value)| !value.trim().is_empty()));
    fields.push(("Keys", format!("{send} sending, {recv} receiving")));

    let mut rows = Vec::new();
    for (label, value) in fields {
        let mut lines = value.lines();
        rows.push([format!("{label}:"), lines.next().unwrap_or("").to_string()]);
        rows.extend(lines.map(|line| [String::new(), line.to_string()]));
    }
    for line in ui::table(&rows, " ", &[]) {
        println!("{line}");
    }
    Ok(())
}

fn edit(username: &Name) -> Result<()> {
    let contact = Contact::open(username)?;
    let path = contact.card_path();
    if !path.exists() {
        contact.save_card(&Card::default())?;
    }
    ui::edit_toml::<Card>(&path)?;
    Ok(())
}

fn prompt_optional(label: &str) -> Result<Option<String>> {
    let value = ui::prompt_line(&format!("{label} (optional): "))?.unwrap_or_default();
    let value = value.trim();
    Ok((!value.is_empty()).then(|| value.to_string()))
}

fn add(username: Option<Name>) -> Result<()> {
    let (username, card) = match username {
        Some(username) => (username, Card::default()),
        None => prompt_for_contact()?,
    };
    let contact = Contact::create(&username, &card)?;
    eprintln!("added contact {}", contact.name);
    Ok(())
}

fn prompt_for_contact() -> Result<(Name, Card)> {
    let username = loop {
        let Some(input) = ui::prompt_line("Username (lowercase letters and digits): ")? else {
            bail!("cancelled");
        };
        match input.trim().parse::<Name>() {
            Err(why) => eprintln!("  usernames {why}"),
            Ok(name) if Contact::exists(&name)? => {
                eprintln!("  a contact named {name:?} already exists");
            }
            Ok(name) => break name,
        }
    };

    let mut card = Card::default();
    for field in Card::STANDARD_FIELDS {
        if let Some(value) = prompt_optional(field)? {
            card.set(field, &value);
        }
    }

    loop {
        let Some(field) = ui::prompt_line("Custom field name (blank to finish): ")? else {
            break;
        };
        let field = field.trim();
        if field.is_empty() {
            break;
        }
        if Card::STANDARD_FIELDS
            .iter()
            .any(|label| label.eq_ignore_ascii_case(field))
        {
            eprintln!("  {field:?} is a standard field");
            continue;
        }
        let value = ui::prompt_line(&format!("{field}: "))?.unwrap_or_default();
        card.set(field, value.trim());
    }

    Ok((username, card))
}

fn delete(username: &Name, yes: bool) -> Result<()> {
    let contact = Contact::open(username)?;
    let (send, recv) = key_counts(&contact)?;
    if !yes
        && !ui::confirm(&format!(
            "Delete contact {} and erase their keys ({send} sending, {recv} receiving)? This \
             cannot be undone.",
            contact.name
        ))?
    {
        bail!("cancelled");
    }
    contact.delete()?;
    eprintln!("deleted contact {username}");
    Ok(())
}

fn rename(old: &Name, new: &Name) -> Result<()> {
    Contact::open(old)?.rename(new)?;
    eprintln!("renamed contact {old} to {new}");
    Ok(())
}
