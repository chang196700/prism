mod picker;
mod state;
mod view;
use crate::{
    Problem,
    args::{Lang, Options},
};
use crossterm::{
    cursor::{Hide, Show},
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use prism::{FileSource, Limits, Progress, Reader, Session};
use ratatui::{Terminal, backend::CrosstermBackend};
use state::{Action, Browser};
use std::{
    io::{self, IsTerminal},
    path::Path,
    sync::Arc,
    time::Duration,
};

type FileSession = Session<FileSource>;
type Screen = Terminal<CrosstermBackend<io::Stdout>>;

struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), Show, LeaveAlternateScreen);
        let _ = terminal::disable_raw_mode();
    }
}
fn inspect(
    screen: &mut Screen,
    lang: Lang,
    source: FileSource,
    reader: Reader,
    limits: Limits,
) -> Result<FileSession, Problem> {
    source.verify()?;
    let progress = Arc::new(Progress::default());
    let watch = Arc::clone(&progress);
    let (done, ready) = std::sync::mpsc::sync_channel(1);
    let job = std::thread::Builder::new()
        .name("prism-inspect".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let session = Session::monitored(source, reader, limits, &watch);
            let _ = done.send(());
            session
        })?;
    let display = (|| -> io::Result<()> {
        // A short job must not consume keys intended for the document.
        while matches!(
            ready.recv_timeout(Duration::from_millis(60)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            screen.draw(|f| view::progress(f, &progress, lang))?;
            if !job.is_finished()
                && event::poll(Duration::ZERO)?
                && let Event::Key(k) = event::read()?
                && (k.code == KeyCode::Esc
                    || k.code == KeyCode::Char('q')
                    || (k.code == KeyCode::Char('c')
                        && k.modifiers.contains(KeyModifiers::CONTROL)))
            {
                progress.cancel();
            }
        }
        Ok(())
    })();
    if display.is_err() {
        progress.cancel()
    }
    let result = job.join().map_err(|_| Problem {
        exit: 1,
        code: "task.failed",
        message: lang.t("inspection worker failed", "解析任务异常").into(),
    })?;
    display?;
    if progress.cancelled() {
        return Err(prism::Fault::cancelled(0).into());
    }
    Ok(result)
}

pub fn run(file: &Path, reader: Reader, opts: &Options) -> Result<u8, Problem> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(Problem {
            exit: 5,
            code: "terminal.required",
            message: opts
                .lang
                .t(
                    "tui requires an interactive terminal on stdin and stdout",
                    "TUI 需要输入输出均连接到交互式终端",
                )
                .into(),
        });
    }
    let src = FileSource::open(file)?;
    terminal::enable_raw_mode()?;
    let _restore = Restore;
    execute!(io::stdout(), EnterAlternateScreen, Hide)?;
    let mut screen = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    screen.clear()?;
    let title = file
        .file_name()
        .unwrap_or(file.as_os_str())
        .to_string_lossy()
        .to_string();
    let mut session = if matches!(reader, Reader::Auto) {
        Session::preview(src, opts.limits())?
    } else {
        inspect(&mut screen, opts.lang, src, reader, opts.limits())?
    };
    let mut browser = Browser::new(title.clone(), opts.lang, &session);
    loop {
        screen.draw(|f| view::render(f, &mut browser, &session))?;
        let key = match event::read()? {
            Event::Key(k) if k.kind != KeyEventKind::Release => k,
            _ => continue,
        };
        let action = browser.key(key, &session);
        let mut focus = None;
        let all = matches!(action, Action::ExpandAll);
        let replacement = match action {
            Action::Quit => return Ok(session.report().exit_code),
            Action::Stay => continue,
            Action::ExpandAll => {
                focus = browser
                    .selected(&session.report().data)
                    .map(|n| n.path.clone());
                None
            }
            Action::Format(n) => Some(opts.format_reader(n)),
            Action::Schema(p) => match opts.load(Path::new(&p)) {
                Ok(s) => Some(Reader::Schema(Box::new(s))),
                Err(e) => {
                    browser.message = crate::display::printable(&e.message);
                    continue;
                }
            },
            Action::Expand(p) => {
                focus = Some(p);
                None
            }
        };
        let (source, old, limits) = session.into_parts();
        let mut reader = replacement.unwrap_or(old);
        if all && let Reader::Schema(schema) = &mut reader {
            schema.set_expansion(prism::schema::Expansion::All)
        }
        if let Some(p) = &focus {
            reader.expand(p);
        }
        session = inspect(&mut screen, browser.lang, source, reader, limits)?;
        browser = Browser::new(title.clone(), browser.lang, &session);
        if let Some(p) = focus
            && let Some(f) = session.get(&p).first()
        {
            browser.show(&session.report().data, f.id, true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;
    use ratatui::backend::TestBackend;
    fn offline() -> FileSession {
        Session::open("../../samples/split.png", Reader::Auto, Limits::default()).unwrap()
    }
    fn type_keys(b: &mut Browser, s: &FileSession, keys: &str) {
        for c in keys.chars() {
            let key = match c {
                '\n' => KeyCode::Enter,
                '\t' => KeyCode::Tab,
                _ => KeyCode::Char(c),
            };
            b.key(KeyEvent::new(key, KeyModifiers::NONE), s);
        }
    }
    #[test]
    fn navigation_uses_sdk_ranges() {
        let s = offline();
        let d = &s.report().data;
        let mut b = Browser::new("demo".into(), Lang::En, &s);
        type_keys(&mut b, &s, "/idat\n");
        assert_eq!(b.selected(d).unwrap().path, "idat");
        assert_eq!(b.cursor, 60);
        type_keys(&mut b, &s, "x");
        assert_eq!(b.cursor, 77);
        type_keys(&mut b, &s, "g0x10\n");
        assert_eq!(b.selected(d).unwrap().path, "ihdr.width");
        type_keys(&mut b, &s, "\t/ihdr\n ");
        assert!(b.tree.folded.contains(&s.get("ihdr")[0].id));
        type_keys(&mut b, &s, "/ihdr.height\n");
        assert_eq!(b.selected(d).unwrap().path, "ihdr.height");
    }
    #[test]
    fn bit_navigation_and_version_info() {
        let schema = prism::schema::Schema::load("../../samples/frame.ksy")
            .unwrap()
            .with_rules("../../samples/frame.rules")
            .unwrap();
        let s = Session::open(
            "../../samples/frame.bin",
            Reader::Schema(Box::new(schema)),
            Limits::default(),
        )
        .unwrap();
        let d = &s.report().data;
        let mut b = Browser::new("sample".into(), Lang::En, &s);
        for (keys, expected) in [("g0x0:1\n", "flags"), ("g0:5\n", "length")] {
            type_keys(&mut b, &s, keys);
            assert_eq!(b.selected(d).unwrap().path, expected);
        }
        type_keys(&mut b, &s, "g0:8\n");
        assert!(b.message.contains("0–7"));
        type_keys(&mut b, &s, "p");
        assert!(b.info.iter().any(|line| line.contains("normalized")));
        assert!(b.info.iter().any(|line| line.contains("length_ok")));
        type_keys(&mut b, &s, "p");
        assert!(b.info.is_empty());
    }
    #[test]
    fn relation_navigation_visits_both_segments() {
        let s = offline();
        let mut b = Browser::new("split".into(), Lang::En, &s);
        type_keys(&mut b, &s, "/idat\nr");
        assert_eq!(b.cursor, 60);
        type_keys(&mut b, &s, "n");
        assert_eq!(b.cursor, 77);
        type_keys(&mut b, &s, "N");
        assert_eq!(b.cursor, 60);
    }
    fn key(b: &mut Browser, s: &FileSession, code: KeyCode) -> Action {
        b.key(KeyEvent::new(code, KeyModifiers::NONE), s)
    }
    #[test]
    fn format_picker_waits_for_selection_and_preserves_raw_access() {
        let s = Session::preview(
            FileSource::open("../../samples/split.png").unwrap(),
            Limits::default(),
        )
        .unwrap();
        let mut b = Browser::new("split.png".into(), Lang::En, &s);
        let picker = b.picker.as_ref().unwrap();
        assert_eq!(picker.detected, 1);
        assert_eq!(picker.items[0].selector, "png");
        assert_eq!(
            picker
                .items
                .iter()
                .filter(|item| item.selector == "png")
                .count(),
            1
        );
        let expected = prism::formats::EMBEDDED
            .iter()
            .map(|d| 1 + usize::from(d.ksy.is_some()))
            .sum::<usize>();
        assert_eq!(picker.items.len(), expected);
        assert!(s.report().data.fields().is_empty());
        for (w, h) in [(1, 1), (42, 10), (64, 18), (100, 30)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            for code in [KeyCode::End, KeyCode::Home, KeyCode::F(2), KeyCode::F(2)] {
                key(&mut b, &s, code);
                term.draw(|f| view::render(f, &mut b, &s)).unwrap();
            }
            if w >= 100 {
                let text = term
                    .backend()
                    .buffer()
                    .content()
                    .iter()
                    .map(|c| c.symbol())
                    .collect::<String>();
                assert!(text.contains("Choose format") && text.contains("Other formats"));
                assert!(text.contains("Detected") && text.contains("pe32"));
                assert!(text.contains("PgUp/PgDn"));
                for code in [KeyCode::PageDown, KeyCode::End] {
                    key(&mut b, &s, code);
                    term.draw(|f| view::render(f, &mut b, &s)).unwrap();
                }
                let text = term
                    .backend()
                    .buffer()
                    .content()
                    .iter()
                    .map(|c| c.symbol())
                    .collect::<String>();
                assert!(text.contains("pcapng") && text.contains("uimage"));
                assert!(text.contains("Kaitai Struct") && text.contains("@ksy/ipv4"));
                key(&mut b, &s, KeyCode::Home);
                assert!(!text.contains("ihdr.width"));
            }
        }
        key(&mut b, &s, KeyCode::Esc);
        assert!(b.picker.is_none() && b.selected(&s.report().data).is_none());
        type_keys(&mut b, &s, "f");
        assert!(matches!(key(&mut b,&s,KeyCode::Enter),Action::Format(id) if id=="png"));
        type_keys(&mut b, &s, "fmodbus");
        assert!(matches!(key(&mut b,&s,KeyCode::Enter),Action::Format(id) if id=="modbus-rtu"));
        type_keys(&mut b, &s, "f@ksy/ipv4");
        assert!(matches!(key(&mut b,&s,KeyCode::Enter),Action::Schema(id) if id=="@ksy/ipv4"));
    }

    #[test]
    fn picker_keeps_every_candidate_and_all_manual_choices() {
        let mut picker = picker::Picker::new(&prism::Detection {
            candidates: [("mach-o", "high"), ("png", "low")]
                .map(|(id, confidence)| prism::Candidate {
                    format: id.into(),
                    confidence,
                    reason: "shared marker".into(),
                })
                .into(),
            ..Default::default()
        });
        assert_eq!(picker.detected, 2);
        let ids: Vec<_> = picker.items.iter().map(|i| i.selector.as_str()).collect();
        assert_eq!(&ids[..2], &["mach-o", "png"]);
        assert!(ids.contains(&"ipv4") && ids.contains(&"@ksy/ipv4"));
        assert_eq!(
            ids.iter().collect::<std::collections::BTreeSet<_>>().len(),
            ids.len()
        );
        assert!(matches!(picker.key(KeyCode::Down), Action::Stay));
        assert!(matches!(picker.key(KeyCode::Enter), Action::Format(id) if id == "png"));
        for c in "macho".chars() {
            assert!(matches!(picker.key(KeyCode::Char(c)), Action::Stay));
        }
        assert!(matches!(picker.key(KeyCode::Enter), Action::Format(id) if id == "mach-o"));
    }

    #[test]
    fn unknown_input_has_a_navigable_full_list() {
        let s = Session::preview(
            FileSource::open("../../samples/request.rtu").unwrap(),
            Limits::default(),
        )
        .unwrap();
        let mut b = Browser::new("request".into(), Lang::Zh, &s);
        assert_eq!(b.picker.as_ref().unwrap().detected, 0);
        let second = b.picker.as_ref().unwrap().items[1].selector.clone();
        key(&mut b, &s, KeyCode::Down);
        assert!(matches!(key(&mut b,&s,KeyCode::Enter),Action::Format(id) if id==second));
        type_keys(&mut b, &s, "f2");
        assert!(matches!(key(&mut b,&s,KeyCode::Enter),Action::Format(id) if id==second));
        type_keys(&mut b, &s, "fdoes-not-exist");
        assert!(matches!(key(&mut b, &s, KeyCode::Enter), Action::Stay));
        assert!(b.picker.is_some());
        key(&mut b, &s, KeyCode::Esc);
        type_keys(&mut b, &s, "fs");
        assert!(b.picker.is_none() && b.prompt == Some(state::Prompt::Schema));
    }
    #[test]
    fn terminal_sizes_and_languages() {
        let s = offline();
        for lang in [Lang::En, Lang::Zh] {
            let mut b = Browser::new("split.png".into(), lang, &s);
            for (w, h) in [(1, 1), (42, 10), (60, 18), (96, 25), (150, 42)] {
                let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
                for keys in ["", "?", "?", "p", "p", "v", "v", "/idat\n"] {
                    type_keys(&mut b, &s, keys);
                    term.draw(|f| view::render(f, &mut b, &s)).unwrap();
                }
                if w >= 96 {
                    let symbols = term
                        .backend()
                        .buffer()
                        .content()
                        .iter()
                        .map(|c| c.symbol())
                        .collect::<String>();
                    assert!(symbols.contains("PRISM"));
                    assert!(
                        symbols
                            .replace(' ', "")
                            .contains(lang.t("Fields", "字段树")),
                        "{lang:?} {}",
                        &symbols.chars().take(220).collect::<String>()
                    );
                    assert!(symbols.contains("Hex"));
                }
            }
        }
    }
}
