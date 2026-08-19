"""Product/Service catalog commands for GetJobber CLI.

Linear: ATX-974
Research: DockBotclaw/docs/research/travis-jobber-epic-2026-05-20.md

Provides parity with quote_commands / invoice_commands / job_commands so
agents can read the Jobber catalog from the terminal without authoring
ad-hoc GraphQL.

Subcommands:
  getjobber-cli products list [--category C] [--limit N] [--format F]
  getjobber-cli products get <id>
  getjobber-cli products count
"""

from typing import Optional

import typer
from typing_extensions import Annotated

from getjobber_cli.api.client import GraphQLClient, get_authenticated_client
from getjobber_cli.constants import DEFAULT_ITEMS_PER_PAGE, OUTPUT_FORMAT_TABLE
from getjobber_cli.utils.errors import GraphQLError, NotAuthenticatedError
from getjobber_cli.utils.formatters import (
    extract_list_data,
    extract_single_data,
    format_output,
    format_single_item,
    format_table,
    print_error,
)

# Inline GraphQL — keep alongside the command rather than adding to api/queries.py
# until we need them elsewhere.
LIST_PRODUCTS_QUERY = """
query ProductsAndServices($first: Int!, $after: String) {
  productsAndServices(first: $first, after: $after) {
    nodes {
      id
      name
      description
      defaultUnitCost
      markup
      category
      taxable
      visible
    }
    pageInfo { hasNextPage endCursor }
    totalCount
  }
}
"""

GET_PRODUCT_QUERY = """
query ProductOrService($id: EncodedId!) {
  productOrService(id: $id) {
    id
    name
    description
    defaultUnitCost
    markup
    category
    taxable
    visible
  }
}
"""


def _get_authenticated_client() -> GraphQLClient:
    """Get an authenticated GraphQL client, refreshing tokens if needed."""
    return get_authenticated_client()


def list_products(
    limit: Annotated[int, typer.Option(help="Max products to retrieve")] = DEFAULT_ITEMS_PER_PAGE,
    category: Annotated[
        Optional[str], typer.Option(help="Filter by category (case-insensitive)")
    ] = None,
    format: Annotated[
        str, typer.Option(help="Output format: table, json, csv, yaml")
    ] = OUTPUT_FORMAT_TABLE,
):
    """List products and services from Jobber, walking pagination as needed."""
    try:
        client = _get_authenticated_client()
        all_rows = []
        cursor: Optional[str] = None
        fetched = 0
        page_size = min(50, limit)

        while fetched < limit:
            variables = {"first": min(page_size, limit - fetched), "after": cursor}
            result = client.query(LIST_PRODUCTS_QUERY, variables=variables)
            payload = (result or {}).get("productsAndServices") or {}
            nodes = payload.get("nodes") or []
            for n in nodes:
                if category and (n.get("category") or "").lower() != category.lower():
                    continue
                all_rows.append(n)
            fetched += len(nodes)
            page_info = payload.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                break
            cursor = page_info.get("endCursor")

        if format == OUTPUT_FORMAT_TABLE:
            simplified = [
                {
                    "ID": p.get("id", ""),
                    "Name": p.get("name", ""),
                    "Category": p.get("category", ""),
                    "Cost": p.get("defaultUnitCost", ""),
                    "Markup": p.get("markup", ""),
                    "Tax": p.get("taxable", ""),
                    "Visible": p.get("visible", ""),
                }
                for p in all_rows
            ]
            typer.echo(format_table(simplified))
        else:
            typer.echo(format_output(all_rows, format))
    except NotAuthenticatedError:
        print_error("Not authenticated. Run `getjobber-cli login`.")
        raise typer.Exit(code=1)
    except GraphQLError as e:
        print_error(f"GraphQL error: {e}")
        raise typer.Exit(code=1)
    except Exception as e:
        print_error(f"Unexpected error: {str(e)}")
        raise typer.Exit(code=1)


def get_product(
    product_id: Annotated[str, typer.Argument(help="Jobber EncodedId for the product/service")],
    format: Annotated[
        str, typer.Option(help="Output format: table, json, csv, yaml")
    ] = OUTPUT_FORMAT_TABLE,
):
    """Fetch a single product/service by id."""
    try:
        client = _get_authenticated_client()
        result = client.query(GET_PRODUCT_QUERY, variables={"id": product_id})
        node = extract_single_data(result, "productOrService")
        if not node:
            print_error(f"No product found with id={product_id}")
            raise typer.Exit(code=1)
        if format == OUTPUT_FORMAT_TABLE:
            typer.echo(format_single_item(node))
        else:
            typer.echo(format_output(node, format))
    except NotAuthenticatedError:
        print_error("Not authenticated. Run `getjobber-cli login`.")
        raise typer.Exit(code=1)
    except GraphQLError as e:
        print_error(f"GraphQL error: {e}")
        raise typer.Exit(code=1)
    except Exception as e:
        print_error(f"Unexpected error: {str(e)}")
        raise typer.Exit(code=1)


def count_products():
    """Print the total count of products/services in Jobber."""
    try:
        client = _get_authenticated_client()
        result = client.query(LIST_PRODUCTS_QUERY, variables={"first": 1, "after": None})
        total = ((result or {}).get("productsAndServices") or {}).get("totalCount")
        if total is None:
            print_error("Jobber did not return totalCount")
            raise typer.Exit(code=1)
        typer.echo(total)
    except NotAuthenticatedError:
        print_error("Not authenticated. Run `getjobber-cli login`.")
        raise typer.Exit(code=1)
    except GraphQLError as e:
        print_error(f"GraphQL error: {e}")
        raise typer.Exit(code=1)
    except Exception as e:
        print_error(f"Unexpected error: {str(e)}")
        raise typer.Exit(code=1)
