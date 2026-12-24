# Themes, Contrast, and Color Settings

The WirePulse dashboard has eight themes. In 24-bit color, all active text in every theme has a contrast ratio of at least 4.5:1, the WCAG 2 level AA minimum for normal text.

![Four WirePulse themes side by side: default, catppuccin, tokyo-night, and solarized-light](../assets/themes-gallery.png)

The picture shows v1.0.0. Later versions can draw some parts differently.

## 1. Choose a Theme

- **For strongest contrast:** use `default`.
- **For a light background:** use `solarized-light`, the only light theme. It needs 24-bit or 256 colors.
- **For a terminal with only 16 colors:** use `default`.

With no dialog open, press `C` in the dashboard to step through the themes in the order of the table below. To start with one:

```sh
wirepulse --theme nord
```

WirePulse uses the first of these that is set:

1. `--theme <NAME>`
2. `WIREPULSE_THEME`
3. `"theme"` in [`config.json`](cli.md#configuration-and-precedence)
4. The last theme chosen with `C` in a `--save` session
5. `default`

**`C` lasts only until you quit, unless you started with `--save`.** Even then, `WIREPULSE_THEME` or a theme in `config.json` wins the next time you start. To keep a theme without saving test results, set it in `~/.wirepulse/config.json`:

```json
{"theme":"nord"}
```

Theme names are lowercase. An unknown or empty name stops WirePulse with exit code `2` and prints the valid names.

## 2. Contrast Ratios

Higher is easier to read. Ratios are rounded down.

| Theme | Background | Main text | Secondary text | Error text | Lowest of any active text |
| --- | --- | --- | --- | --- | --- |
| `default` | Dark `#0a1120` | 14.8 | 7.8 | 7.2 | 6.2 |
| `catppuccin` | Dark `#1e1e2e` | 9.8 | 6.8 | 6.1 | 5.8 |
| `dracula` | Dark `#20212b` | 13.3 | 7.0 | 5.2 | 5.1 |
| `tokyo-night` | Dark `#1a1b26` | 9.4 | 6.5 | 5.7 | 5.3 |
| `nord` | Dark `#2e3440` | 8.7 | 6.0 | 4.7 | 4.5 |
| `gruvbox` | Dark `#1d2021` | 10.7 | 6.7 | 5.0 | 4.8 |
| `solarized-dark` | Dark `#002b36` | 10.6 | 5.7 | 5.0 | 4.9 |
| `solarized-light` | Light `#fdf6e3` | 10.6 | 4.6 | 5.2 | 4.5 |

Main, secondary, and error text are measured on panels. The last column also covers selected rows, active cards, and key labels. Main text stays above 7:1, the stricter AAA level, on panels, active cards, and selected history rows. Selected rows in menus, such as the route picker, are at least 6.2:1.

Some parts are fainter on purpose:

- **Behind an open dialog:** text is dimmed to between 1.7:1 and 2.5:1. The dialog itself keeps full contrast.
- **Borders and chart grid marks:** these are decoration. Panel borders are between 2.3:1 and 2.8:1.

The ratios apply only to 24-bit color. With fewer colors, the dashboard uses substitutes:

- **256 colors:** some text can fall slightly below 4.5:1.
- **16 colors:** much of the text in `nord` and `solarized-light` becomes hard to read, at under 2:1 in places. Use `default` or `--no-color`.

If your terminal supports 24-bit color but the themes look wrong, which can happen over SSH, try this on macOS or Linux:

```sh
COLORTERM=truecolor wirepulse
```

## 3. Turn Color Off or On

```sh
wirepulse --no-color
```

Without color, the dashboard uses your terminal's own text and background colors. Bold, underlined, and inverted text highlight items instead.

These settings control the dashboard. Results from commands such as `wirepulse run` and `wirepulse history` never contain color codes. Error messages and `--help` can still use color or bold text.

The first match decides:

| Order | Setting | Dashboard color |
| --- | --- | --- |
| 1 | `--no-color` | Off |
| 1 | `--color` | On, with the `NO_COLOR` exception below |
| 2 | `TERM=dumb`, or `NO_COLOR` with any value, even `0` | Off |
| 3 | `CLICOLOR_FORCE` with any value except `0` | On |
| 4 | `CLICOLOR=0` | Off |
| 5 | `"color"` in `config.json` | `true` is on, `false` is off |
| 6 | Nothing set | On, if the terminal reports color support |

An empty `NO_COLOR` or `CLICOLOR_FORCE` counts as not set. Passing `--color` and `--no-color` together is an error.

**Known issue:** `--color` does not bring color back to the dashboard while `NO_COLOR` is set. Selected rows also lose their highlight, and `config show` still reports that color is on. On macOS and Linux, remove the variable for that run instead:

```sh
env -u NO_COLOR wirepulse
```

## 4. Use Plain ASCII

If borders or charts show as boxes or question marks, use ASCII characters only:

```sh
wirepulse --no-unicode
```

Borders, charts, and arrows change to characters such as `|`, `*`, `v`, and `^`. Color stays on. Any other non-ASCII character, for example in a provider name, shows as `?`.

The first match decides: `--no-unicode` or `--unicode`, then `TERM=dumb` (ASCII), then `"unicode"` in `config.json`, then Unicode.

For the plainest dashboard, use both options:

```sh
wirepulse --no-color --no-unicode
```

## 5. Check Your Settings

```sh
wirepulse config show --offline
```

This prints the `theme`, `no_color`, and `ascii` values and where each one came from. It sends no network traffic.
