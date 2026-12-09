use super::*;

fn run(args: &[&str]) -> (String, i8) {
    match command(args.iter().map(|a| a.to_string()).collect()).unwrap() {
        Command::Run(path, verbosity) => (path, verbosity),
        _ => panic!("not to run"),
    }
}

#[test]
fn each_v_is_a_level_more_and_each_q_a_level_less() {
    assert_eq!(run(&[]), (config::DEFAULT_PATH.to_string(), 0));
    assert_eq!(run(&["-v"]).1, 1);
    assert_eq!(run(&["--verbose", "conf"]), ("conf".to_string(), 1));
    assert_eq!(run(&["-vv"]).1, 2);
    assert_eq!(run(&["-v", "-v"]).1, 2);
    assert_eq!(run(&["-q"]).1, -1);
    assert_eq!(run(&["--quiet"]).1, -1);
    assert_eq!(run(&["-vq"]).1, 0);
}

#[test]
fn the_levels_move_as_far_as_there_are_some() {
    use log::Level::*;
    assert_eq!(Warn.shifted(1), Info);
    assert_eq!(Warn.shifted(2), Debug);
    assert_eq!(Warn.shifted(9), Debug);
    assert_eq!(Warn.shifted(-1), Notice);
    assert_eq!(Warn.shifted(-9), Error);
    assert_eq!(Notice.shifted(-1), Error);
    assert_eq!(Error.shifted(1), Notice);
    assert_eq!(Debug.shifted(-1), Info);
    assert_eq!(Info.shifted(0), Info);
}

#[test]
fn an_option_that_is_not_one_is_refused() {
    assert!(command(vec!["-x".to_string()]).is_err());
}
