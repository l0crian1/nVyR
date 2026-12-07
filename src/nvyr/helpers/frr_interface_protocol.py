"""Integrated FRR process and shared-interface configuration ownership."""


class InterfaceProtocol:
    def lines(self, text):
        """Keep shared interface headers and select only commands owned by this protocol."""
        context = None
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith('!'):
                yield line, None
                continue
            if self.process.fullmatch(line) or line.startswith('interface '):
                context = line
            elif line and not line[0].isspace() and not line.startswith('!'):
                context = None

            scope = None
            if context is not None:
                if self.process.fullmatch(context):
                    scope = context
                elif line.strip().removeprefix('no ').startswith(self.interface_prefix):
                    scope = context
            yield line, scope

    def desired(self, text):
        scopes = {scope for _, scope in self.lines(text) if scope is not None}
        return self.select(text, sorted(scopes))

    def select(self, text, scopes):
        commands = {scope: set() for scope in scopes}
        present = set()
        for line, scope in self.lines(text):
            if scope not in commands:
                continue
            present.add(scope)
            if line != scope:
                commands[scope].add(' '.join(line.split()))

        result = {scope: [] for scope in scopes}
        for scope in present:
            interface = scope.startswith('interface ')
            lines = self.normalize(commands[scope], interface)
            if lines or not interface:
                result[scope] = ['\n'.join([scope, *(' ' + line for line in lines), 'exit'])]
        return result

    def replace(self, text, desired):
        lines = []
        removing_process = False
        for line, scope in self.lines(text):
            if self.process.fullmatch(line):
                removing_process = scope in desired
            elif line == 'exit' and removing_process:
                removing_process = False
                continue
            elif line and not line[0].isspace() and not line.startswith('!'):
                removing_process = False
            if scope not in desired and line.strip() != 'end':
                lines.append(line)

        for scope, blocks in sorted(desired.items()):
            lines.extend(blocks)
        return '\n'.join([*lines, 'end', ''])
