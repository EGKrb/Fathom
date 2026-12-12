# Plugin exception

Fathom is distributed under the GNU General Public License version 3: the license of
[x64dbg](https://github.com/x64dbg/x64dbg), which Fathom is built on. Its text is in [LICENSE](LICENSE), unmodified.

x64dbg grants one more permission, for plugins. In x64dbg's own license file it is written into the license text,
as a section "2. Treatment of plugins" (the sections after it renumbered). Fathom keeps the license text as published
by the Free Software Foundation and states that permission here, as an additional permission under section 7 of the
GPL-3.0. Its wording, from x64dbg:

> This license does not affect plugins, i.e., dynamically linked libraries, that use the provided plugin interface
> mechanism of x64dbg for contibuting additional features to the x64dbg project and can only be run from x64dbg. In
> fact you are allowed to create and share (non-)commercial, non-standalone closed-source plugins for x64dbg under
> your own license.

Fathom keeps this permission as it is: plugins that use this plugin interface (the plugin SDK, `pluginsdk\` in a
Fathom release) and can only be run from x64dbg or Fathom are not affected by the GPL-3.0.
