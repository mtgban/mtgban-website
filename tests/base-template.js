import { read } from './metrics-helpers.js';

const shared = read('templates/partials/base-shared.html');

// readBase returns a base template, path relative to templates/, with the
// blocks it takes from partials/base-shared.html written in, as a page gets it.
export function readBase(file) {
    return read('templates/' + file).replace(/{{template "(base-[^"]+)"[^}]*}}/g, (_, name) => {
        const open = '{{define "' + name + '" -}}\n';
        const start = shared.indexOf(open);
        if (start < 0) throw new Error(file + ': ' + name + ' is not in base-shared.html');
        return shared.slice(start + open.length, shared.indexOf('\n{{- end}}', start));
    });
}
