use super::*;

#[test]
fn a_level_has_what_is_at_it_and_above_it() {
    set_level(Level::Warn);
    assert!(enabled(Level::Error) && enabled(Level::Warn));
    assert!(!enabled(Level::Info) && !enabled(Level::Debug));
    set_level(Level::Debug);
    assert!(enabled(Level::Info) && enabled(Level::Debug));
    set_level(Level::Warn);
    assert_eq!(level(), Level::Warn);
}

#[test]
fn levels_are_named_in_any_case() {
    for level in [Level::Error, Level::Warn, Level::Info, Level::Debug] {
        assert_eq!(Level::parse(level.name()), Some(level));
        assert_eq!(Level::parse(&level.name().to_ascii_uppercase()), Some(level));
    }
    assert_eq!(Level::parse("loud"), None);
    assert_eq!(Level::parse(""), None);
}

#[test]
fn the_journal_has_a_priority_for_each_line_and_a_terminal_none() {
    assert_eq!(lines(Level::Warn, "a\nb", true), "<4>a\n<4>b\n");
    assert_eq!(lines(Level::Error, "x", true), "<3>x\n");
    assert_eq!(lines(Level::Info, "x", true), "<6>x\n");
    assert_eq!(lines(Level::Debug, "x", true), "<7>x\n");
    assert_eq!(lines(Level::Info, "a\nb", false), "a\nb\n");
}
