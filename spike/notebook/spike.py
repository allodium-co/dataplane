import marimo

__generated_with = "0.26.0"
app = marimo.App(width="medium")


@app.cell
def _():
    import marimo as mo
    import allodium_dpop
    return allodium_dpop, mo


@app.cell
def _(allodium_dpop):
    # The user's token and the kernel's own DPoP key, placed in the pod by hand.
    trino = allodium_dpop.trino_engine(
        "wh-796c09d8-81f0-4d00-aed8-be8c06a5493a.lakehouse.localhost"
    )
    return (trino,)


@app.cell
def _(mo, trino):
    who = mo.sql(
        f"""
        SELECT current_user AS trino_user, count(*) AS nations
        FROM tpch.tiny.nation
        """,
        engine=trino
    )
    return (who,)


if __name__ == "__main__":
    app.run()
