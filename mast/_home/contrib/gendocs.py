"""
Write the documentation of this installation to a folder, as HTML and
Markdown: the guides, and the references that are made from the code
(`mast.docs`). `mast web` and `mastd` serve the same documents at
`/docs/`.

    ./mast-python contrib/gendocs.py -o doc
"""
import mast.cli
from mast import docs
from mast.cli import Params, Option


class Main(Params):
    out_dir: str = Option("doc", short="o", help="The folder to write to.")


def main(params: Main):
    """Write the documentation of this installation to a folder, as HTML
    and Markdown."""
    for path in docs.write(params.out_dir):
        print("Output: {}".format(path))


if __name__ == "__main__":
    cli = mast.cli.Cli(main=main)
    cli.run()
