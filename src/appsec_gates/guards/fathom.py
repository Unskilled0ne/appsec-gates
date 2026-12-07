#!/usr/bin/env python3
"""fathom - reject abusively deep GraphQL queries before they execute.

A GraphQL schema with a recursive relationship (``User.friends: [User]``) lets a
client nest a query arbitrarily deep: ``friends { friends { friends ... } }``.
Each level multiplies the resolver work, so one small request can fan out into a
denial of service. The fix is to measure the query's depth against the parsed
document and refuse anything over a configured limit *before* execution.

  * query_depth(query)              - max selection-set depth of the query.
  * execute_safe(schema, query, limit)  - rejects over-deep queries, else runs.
        Use this.
  * execute_unsafe(schema, query)   - runs with no depth guard; included ONLY to
        demonstrate the abuse in the tests.
"""
from __future__ import annotations

from graphql import GraphQLSchema, parse
from graphql.execution import execute as _execute_graphql, ExecutionResult
from graphql.language import FieldNode, OperationDefinitionNode


class DepthLimitExceeded(Exception):
    """The query nests deeper than the configured limit."""


def _node_depth(node, depth: int = 0) -> int:
    selection_set = getattr(node, "selection_set", None)
    if not selection_set:
        return depth
    return max(
        (_node_depth(f, depth + 1) for f in selection_set.selections if isinstance(f, FieldNode)),
        default=depth,
    )


def query_depth(query: str) -> int:
    """Return the maximum field-selection depth across the query's operations."""
    document = parse(query)
    return max(
        (_node_depth(d) for d in document.definitions if isinstance(d, OperationDefinitionNode)),
        default=0,
    )


def execute_unsafe(schema: GraphQLSchema, query: str) -> ExecutionResult:
    """DO NOT USE for untrusted clients. Executes with no depth guard."""
    return _execute_graphql(schema, parse(query))


def execute_safe(schema: GraphQLSchema, query: str, limit: int) -> ExecutionResult:
    """Execute only if the query's depth is within `limit`; else raise."""
    depth = query_depth(query)
    if depth > limit:
        raise DepthLimitExceeded(f"query depth {depth} exceeds limit {limit}")
    return _execute_graphql(schema, parse(query))


if __name__ == "__main__":
    import sys
    print("depth:", query_depth(sys.argv[1] if len(sys.argv) > 1 else "{ me { name } }"))
