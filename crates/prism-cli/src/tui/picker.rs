//! A choice is made only on Enter. Filtering, scrolling and resize events
//! never run a parser or change the current document.
use super::state::Action;
use crossterm::event::KeyCode;
use prism::{Candidate, Detection, Parser as _, formats};

pub struct Choice {
    pub selector: String,
    pub aliases: Vec<&'static str>,
    pub candidate: Option<Candidate>,
    pub manual: bool,
    pub schema: bool,
}

pub struct Picker {
    pub items: Vec<Choice>,
    pub visible: Vec<usize>,
    pub selected: usize,
    pub filter: String,
    pub detected: usize,
    pub page: usize,
}

impl Picker {
    pub fn new(detection: &Detection) -> Self {
        let mut items = Vec::new();
        let mut push = |desc: &formats::Descriptor, candidate: Option<Candidate>| {
            items.push(Choice {
                selector: desc.id.to_owned(),
                aliases: desc.aliases().collect(),
                manual: !desc.capabilities().probe,
                candidate,
                schema: false,
            });
        };
        for candidate in &detection.candidates {
            if let Some(desc) = formats::find(&candidate.format) {
                push(desc, Some(candidate.clone()));
            }
        }
        for desc in formats::EMBEDDED {
            if !detection.candidates.iter().any(|c| c.format == desc.id) {
                push(desc, None);
            }
        }
        let detected = items
            .iter()
            .take_while(|item| item.candidate.is_some())
            .count();
        for desc in formats::EMBEDDED.iter().filter(|d| d.ksy.is_some()) {
            items.push(Choice {
                selector: format!("@ksy/{}", desc.id),
                aliases: Vec::new(),
                candidate: None,
                manual: true,
                schema: true,
            });
        }
        Self {
            visible: (0..items.len()).collect(),
            items,
            selected: 0,
            filter: String::new(),
            detected,
            page: 8,
        }
    }
    fn update(&mut self) {
        let s = self.filter.trim().to_ascii_lowercase();
        let number = s.parse::<usize>().ok();
        self.visible.clear();
        let mut exact = None;
        for (i, item) in self.items.iter().enumerate() {
            if item.selector.eq_ignore_ascii_case(&s)
                || item.aliases.iter().any(|a| a.eq_ignore_ascii_case(&s))
            {
                exact = Some(self.visible.len());
            }
            let keep = match number {
                Some(n) => n == i + 1,
                None => {
                    item.selector.to_ascii_lowercase().contains(&s)
                        || item
                            .aliases
                            .iter()
                            .any(|a| a.to_ascii_lowercase().contains(&s))
                }
            };
            if keep {
                self.visible.push(i)
            }
        }
        self.selected = exact.unwrap_or(0);
    }
    pub fn key(&mut self, code: KeyCode) -> Action {
        match code {
            KeyCode::Up | KeyCode::BackTab => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Tab => self.selected += 1,
            KeyCode::Home => self.selected = 0,
            KeyCode::End => self.selected = self.visible.len(),
            KeyCode::PageDown => self.selected += self.page,
            KeyCode::PageUp => self.selected = self.selected.saturating_sub(self.page),
            KeyCode::Backspace => {
                self.filter.pop();
                self.update()
            }
            KeyCode::Char(c) if !c.is_control() && self.filter.len() < 128 => {
                self.filter.push(c);
                self.update()
            }
            KeyCode::Enter => {
                if let Some(index) = self.visible.get(self.selected) {
                    let item = &self.items[*index];
                    return if item.schema {
                        Action::Schema(item.selector.clone())
                    } else {
                        Action::Format(item.selector.clone())
                    };
                }
            }
            _ => {}
        }
        self.selected = self.selected.min(self.visible.len().saturating_sub(1));
        Action::Stay
    }
}
