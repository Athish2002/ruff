use itertools::Itertools;

use ruff_macros::{ViolationMetadata, derive_message_formats};
use ruff_python_ast::{self as ast, helpers::is_dunder};
use ruff_python_semantic::{AnyImport, Binding, Imported, ResolvedReference, Scope};
use ruff_python_trivia::{SimpleTokenKind, SimpleTokenizer};
use ruff_text_size::Ranged;

use crate::Violation;
use crate::checkers::ast::Checker;
use crate::codes::Category;
use crate::package::PackageRoot;
use crate::rules::pylint::helpers::is_underscore_prefixed_public_member;

/// ## What it does
/// Checks for import statements that import a private name (a name starting
/// with an underscore `_`) from another module.
///
/// ## Why is this bad?
/// [PEP 8] states that names starting with an underscore are private. Thus,
/// they are not intended to be used outside of the module in which they are
/// defined.
///
/// Further, as private imports are not considered part of the public API, they
/// are prone to unexpected changes, especially outside of semantic versioning.
///
/// Instead, consider using the public API of the module.
///
/// This rule ignores private name imports that are exclusively used in type
/// annotations. Ideally, types would be public; however, this is not always
/// possible when using third-party libraries.
///
/// ## Known problems
/// Does not ignore private name imports from within the module that defines
/// the private name if the module is defined with [PEP 420] namespace packages
/// (i.e., directories that omit the `__init__.py` file). Namespace packages
/// must be configured via the [`namespace-packages`] setting.
///
/// ## Example
/// ```python
/// from foo import _bar
/// ```
///
/// ## Options
/// - `namespace-packages`
///
/// ## References
/// - [PEP 8: Naming Conventions](https://peps.python.org/pep-0008/#naming-conventions)
/// - [Semantic Versioning](https://semver.org/)
///
/// [PEP 8]: https://peps.python.org/pep-0008/
/// [PEP 420]: https://peps.python.org/pep-0420/
#[derive(ViolationMetadata)]
#[violation_metadata(preview_since = "v0.1.14", category = Category::Pedantic)]
pub(crate) struct ImportPrivateName {
    name: String,
    module: Option<String>,
}

impl Violation for ImportPrivateName {
    #[derive_message_formats]
    fn message(&self) -> String {
        let ImportPrivateName { name, module } = self;
        match module {
            Some(module) => {
                format!("Private name import `{name}` from external module `{module}`")
            }
            None => format!("Private name import `{name}`"),
        }
    }
}

/// PLC2701
pub(crate) fn import_private_name(checker: &Checker, scope: &Scope) {
    for binding_id in scope.binding_ids() {
        let binding = checker.semantic().binding(binding_id);
        let Some(import) = binding.as_any_import() else {
            continue;
        };

        let head_is_typing_only = is_typing_only(checker, binding);
        check_import(checker, binding, &import, head_is_typing_only);

        // Multiple `import pkg.sub` statements bind the same root name (`pkg`),
        // so earlier submodule imports are shadowed by later imports of `pkg`.
        if matches!(import, AnyImport::SubmoduleImport(_) | AnyImport::Import(_)) {
            for shadowed_id in scope.shadowed_bindings(binding_id).skip(1) {
                let shadowed = checker.semantic().binding(shadowed_id);
                let Some(shadowed_import @ AnyImport::SubmoduleImport(_)) =
                    shadowed.as_any_import()
                else {
                    break;
                };
                let same_root =
                    import.module_name().first() == shadowed_import.module_name().first();
                let typing_only =
                    (same_root && head_is_typing_only) || is_typing_only(checker, shadowed);
                check_import(checker, shadowed, &shadowed_import, typing_only);
            }
        }
    }
}

fn check_import(checker: &Checker, binding: &Binding, import: &AnyImport, typing_only: bool) {
    let module_name = import.module_name();
    let Some(root_module) = module_name.first() else {
        return;
    };

    // Relative imports are not a public API.
    // Ex) `from . import foo`
    if module_name.starts_with(&["."]) {
        return;
    }

    let member_name = import.member_name();

    // We can also ignore dunder names.
    // Ex) `from __future__ import annotations`
    // Ex) `from foo import __version__`
    if is_dunder(root_module) || is_dunder(&member_name) {
        return;
    }

    // Ignore private imports from the same module.
    // Ex) `from foo import _bar` within `foo/baz.py`
    if checker
        .package()
        .map(PackageRoot::path)
        .is_some_and(|path| path.ends_with(root_module))
    {
        return;
    }

    let qualified_name = import.qualified_name();

    // Ignore public imports; require at least one private name.
    // Ex) `from foo import bar`
    let Some((index, private_name)) = qualified_name
        .segments()
        .iter()
        .find_position(|name| name.starts_with('_') && !is_dunder(name))
    else {
        return;
    };

    if is_underscore_prefixed_public_member(qualified_name) {
        return;
    }

    // Ignore private imports used exclusively for typing.
    if typing_only {
        return;
    }

    let name = (*private_name).to_string();
    let module = if index > 0 {
        Some(qualified_name.segments()[..index].join("."))
    } else {
        None
    };
    let range = match binding.source.map(|id| checker.semantic().statement(id)) {
        Some(ast::Stmt::ImportFrom(ast::StmtImportFrom { module, names, .. })) => {
            if index < module_name.len() {
                module.as_ref().map_or(binding.range(), |module| {
                    SimpleTokenizer::starts_at(module.start(), checker.locator().contents())
                        .skip_trivia()
                        .find(|token| {
                            token.kind == SimpleTokenKind::Name
                                && checker.locator().slice(token.range()) == *private_name
                        })
                        .map_or(binding.range(), |token| token.range())
                })
            } else {
                names
                    .iter()
                    .find(|alias| alias.name.as_str() == member_name)
                    .map_or(binding.range(), |alias| alias.name.range())
            }
        }
        _ => binding.range(),
    };

    checker.report_diagnostic(ImportPrivateName { name, module }, range);
}

/// Returns `true` if `binding` has references and all of them are in a typing context.
fn is_typing_only(checker: &Checker, binding: &Binding) -> bool {
    !binding.references.is_empty()
        && binding
            .references()
            .map(|reference_id| checker.semantic().reference(reference_id))
            .all(is_typing)
}

/// Returns `true` if the [`ResolvedReference`] is in a typing context.
fn is_typing(reference: &ResolvedReference) -> bool {
    reference.in_typing_context() || reference.in_runtime_evaluated_annotation()
}
