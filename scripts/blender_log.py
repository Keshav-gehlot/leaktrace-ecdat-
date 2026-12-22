"""Builds the models of the 3D log view and the picture on the sign-in page with Blender.

    pip install bpy          # Blender 5.3 as a Python package; it needs Python 3.13
    python scripts/blender_log.py                 # writes src/leaktrace/web/log.glb
    python scripts/blender_log.py --picture       # also renders src/leaktrace/web/log.webp (some minutes)
    python scripts/blender_log.py --look DIR      # a quick picture of every model, to check them

Blender is needed only to change the models. LeakTrace itself uses the finished files.
The shading in corners is computed here once and stored in the models, so the browser need not do it."""
from __future__ import annotations

import argparse
import math
from pathlib import Path

import bpy
from mathutils import Vector

WEB = Path(__file__).resolve().parents[1] / "src/leaktrace/web"
R, TURN, RISE = 3.0, 14, 1.12            # radius, entries per turn, height per turn: the same as in chain3d.html
WIDE, DEEP, TALL = 1.16, .84, .78        # one entry: along the chain, towards the middle, upwards
WHITE = (1, 1, 1, 1)


def material(name, rough=.45, metal=0.0, colour=WHITE):
    m = bpy.data.materials.new(name)
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value, b.inputs["Roughness"].default_value, b.inputs["Metallic"].default_value = colour, rough, metal
    return m


def finish(o, bevel=0.0, segments=3, angle=35):
    """Round the edges, keep the flat faces flat, apply everything."""
    bpy.context.view_layer.objects.active = o
    bpy.ops.object.select_all(action="DESELECT")
    o.select_set(True)
    bpy.ops.object.transform_apply(location=True, rotation=True, scale=True)
    if bevel:
        b = o.modifiers.new("b", "BEVEL")
        b.width, b.segments, b.limit_method, b.angle_limit = bevel, segments, "ANGLE", math.radians(angle)
        b.harden_normals = True
    bpy.ops.object.shade_smooth()
    o.modifiers.new("n", "WEIGHTED_NORMAL").keep_sharp = True
    for m in list(o.modifiers):
        bpy.ops.object.modifier_apply(modifier=m.name)
    return o


def cube(size, at=(0, 0, 0), bevel=0.0, turn=(0, 0, 0), segments=3):
    bpy.ops.mesh.primitive_cube_add(size=1, location=at, rotation=turn)
    o = bpy.context.object
    o.scale = size
    return finish(o, bevel, segments)


def tube(r, depth, at=(0, 0, 0), turn=(0, 0, 0), sides=48, bevel=0.0):
    bpy.ops.mesh.primitive_cylinder_add(vertices=sides, radius=r, depth=depth, location=at, rotation=turn)
    return finish(bpy.context.object, bevel, 2)


def torus(r, thick, at=(0, 0, 0), turn=(0, 0, 0), major=48, minor=10):
    bpy.ops.mesh.primitive_torus_add(major_radius=r, minor_radius=thick, major_segments=major, minor_segments=minor, location=at, rotation=turn)
    return finish(bpy.context.object)


def turned(profile, sides=96):
    """A body of revolution around the vertical axis from (radius, height) points."""
    n, me = len(profile), bpy.data.meshes.new("turned")
    verts = [(r * math.cos(a), r * math.sin(a), z) for k in range(sides) for a in [2 * math.pi * k / sides] for r, z in profile]
    faces = [(k * n + i, (k + 1) % sides * n + i, (k + 1) % sides * n + (i + 1) % n, k * n + (i + 1) % n) for k in range(sides) for i in range(n)]
    me.from_pydata(verts, [], faces)
    o = bpy.data.objects.new("turned", me)
    bpy.context.scene.collection.objects.link(o)
    bpy.context.view_layer.objects.active = o
    o.select_set(True)
    bpy.ops.object.mode_set(mode="EDIT")
    bpy.ops.mesh.select_all(action="SELECT")
    bpy.ops.mesh.normals_make_consistent()
    bpy.ops.object.mode_set(mode="OBJECT")
    return o


def cut(o, tool):
    m = o.modifiers.new("cut", "BOOLEAN")
    m.object, m.operation, m.solver = tool, "DIFFERENCE", "EXACT"
    bpy.context.view_layer.objects.active = o
    bpy.ops.object.modifier_apply(modifier="cut")
    bpy.data.objects.remove(tool)
    return o


def joined(name, mat, *parts):
    bpy.ops.object.select_all(action="DESELECT")
    for p in parts:
        p.select_set(True)
    bpy.context.view_layer.objects.active = parts[0]
    if len(parts) > 1:
        bpy.ops.object.join()
    o = bpy.context.object
    o.name = o.data.name = name
    o.data.materials.clear()
    o.data.materials.append(mat)
    return o


# ---- the models -----------------------------------------------------------------------------------
# An entry looks outwards along +x; the chain runs along y. A tongue on one side sits in the groove of the next entry.

def entry_body():
    bpy.ops.mesh.primitive_cube_add(size=1)
    body = bpy.context.object
    body.scale = (DEEP, WIDE, TALL)
    bpy.ops.object.transform_apply(scale=True)
    bpy.ops.mesh.primitive_cube_add(size=1, location=(0, -WIDE / 2, 0))
    groove = bpy.context.object
    groove.scale = (DEEP * .46, .2, TALL * .5)
    cut(body, groove)
    bpy.ops.mesh.primitive_cube_add(size=1, location=(DEEP / 2 + .02, 0, 0))
    field = bpy.context.object                                      # the sunken field on the front
    field.scale = (.1, WIDE * .8, TALL * .72)
    cut(body, field)
    return [finish(body, .035), cube((DEEP * .4, .2, TALL * .42), (0, WIDE / 2 + .05, 0), .03)]


FRONT = DEEP / 2 - .03                                              # where the sunken field lies


def models():
    stone, seal, metal = material("entry", .5), material("seal", .28, .55), material("metal", .34, .7)
    side = (0, math.pi / 2, 0)
    # a document handed over: a page with a folded corner and three lines
    page = cube((.05, .42, .46), (FRONT + .012, -.2, 0), .012)
    fold = cube((.05, .17, .17), (FRONT + .02, -.2 + .21, .23), .008, (math.pi / 4, 0, 0))
    lines = [cube((.03, w, .04), (FRONT + .045, -.2 - (.28 - w) / 2, z), .01, segments=2) for w, z in ((.28, .06), (.28, -.04), (.18, -.14))]
    stamp = tube(.12, .05, (FRONT + .012, .24, 0), side, 32, .012)
    stamp_ring = torus(.165, .017, (FRONT + .02, .24, 0), side, 40, 8)
    yield joined("entry_out", stone, *entry_body(), page, fold, *lines, stamp, stamp_ring)
    # a copy found: a magnifying glass
    lens = torus(.17, .035, (FRONT + .03, -.06, .05), side, 40, 10)
    grip = cube((.06, .07, .26), (FRONT + .03, .12, -.14), .025, (math.radians(45), 0, 0))
    dot = tube(.06, .05, (FRONT + .015, -.06, .05), side, 24, .012)
    yield joined("entry_find", stone, *entry_body(), lens, grip, dot)
    # anything else: two quiet bars
    yield joined("entry_rest", stone, *entry_body(), cube((.035, .5, .07), (FRONT + .01, -.06, .08), .015), cube((.035, .3, .07), (FRONT + .01, -.16, -.08), .015))
    # the log head signed by enough witnesses: a coin edge with three clasps
    out = R + DEEP / 2 + .3
    band = finish(turned([(out, -.075), (out + .15, -.075), (out + .15, .075), (out, .075)], 144), .028, 3, 60)
    rim = [tube(.03, .13, ((out + .16) * math.cos(a), (out + .16) * math.sin(a), 0), sides=10) for a in (2 * math.pi * k / 96 for k in range(96))]
    clasps = [cube((.3, .52, .3), ((out + .07) * math.cos(a), (out + .07) * math.sin(a), 0), .05, (0, 0, a)) for a in (2 * math.pi * k / 3 + .5 for k in range(3))]
    yield joined("ring", seal, band, *rim, *clasps)
    yield joined("ring_thin", metal, finish(turned([(out + .03, -.022), (out + .1, -.022), (out + .1, .022), (out + .03, .022)], 144), .008, 2, 60))
    # renewed evidence: a cage around the entry
    w, d, t = WIDE / 2 + .05, DEEP / 2 + .06, TALL / 2 + .06
    bars = [cube((.045, .045, 2 * t), (x * d, y * w, 0), .014, segments=2) for x in (-1, 1) for y in (-1, 1)]
    bars += [cube((2 * d, .045, .045), (0, y * w, z * t), .014, segments=2) for y in (-1, 1) for z in (-1, 1)]
    bars += [cube((.045, 2 * w, .045), (x * d, 0, z * t), .014, segments=2) for x in (-1, 1) for z in (-1, 1)]
    yield joined("cage", metal, *bars)
    # another company's store: a foot, a pole one unit high (stretched in the browser), a head and a clamp for each hash held
    yield joined("store_foot", metal, tube(.62, .14, (0, 0, .07), sides=64, bevel=.035), tube(.4, .14, (0, 0, .2), sides=64, bevel=.035), tube(.17, .2, (0, 0, .35), sides=48, bevel=.03))
    yield joined("store_pole", metal, tube(.07, 1, (0, 0, .5), sides=32))
    yield joined("store_head", metal, tube(.24, .1, (0, 0, .05), sides=48, bevel=.03), cube((.3, .3, .3), (0, 0, .26), .05))
    yield joined("store_clamp", seal, tube(.2, .2, (0, 0, 0), sides=40, bevel=.045), cube((.3, .14, .12), (.24, 0, 0), .03), torus(.21, .022, (0, 0, 0), major=40, minor=8))
    # the ground: a turned disc with grooves
    p, edge = [(0.01, -.32), (6.6, -.32), (6.75, -.26), (6.75, -.08), (6.65, 0)], 6.65
    for g in (6.2, 5.6, 5.0, 2.2, 1.6):
        p += [(g + .05, 0), (g + .035, -.045), (g - .035, -.045), (g - .05, 0)]
    yield joined("ground", material("ground", .75), finish(turned(p + [(0.01, 0)], 160)))


# ---- shading, output -------------------------------------------------------------------------------

def shade(o, room=()):
    """Store how much light reaches each point (ambient occlusion) in the model; `room` stands around it meanwhile."""
    sc = bpy.context.scene
    sc.render.engine, sc.cycles.device, sc.cycles.samples = "CYCLES", "CPU", 96
    sc.world = sc.world or bpy.data.worlds.new("w")
    sc.world.light_settings.distance = .7
    o.data.color_attributes.new("Color", "BYTE_COLOR", "CORNER")
    bpy.ops.object.select_all(action="DESELECT")
    o.select_set(True)
    bpy.context.view_layer.objects.active = o
    sc.render.bake.target = "VERTEX_COLORS"
    others = [x for x in bpy.data.objects if x is not o and x not in room and not x.hide_render]
    for x in others:
        x.hide_render = True
    bpy.ops.object.bake(type="AO")
    for x in others:
        x.hide_render = False
    for c in o.data.color_attributes["Color"].data:                 # never quite black
        v = .28 + .72 * c.color[0]
        c.color = (v, v, v, 1)


def neighbours(o):
    for s in (-1, 1):
        n = o.copy()
        n.location = (0, s * (WIDE + .02), 0)
        bpy.context.scene.collection.objects.link(n)
        yield n


def build() -> dict:
    bpy.ops.wm.read_factory_settings(use_empty=True)
    out = {}
    for o in models():
        around = list(neighbours(o)) if o.name.startswith("entry") else []
        shade(o, around)
        for n in around:
            bpy.data.objects.remove(n)
        out[o.name] = o
    return out


def export(objects: dict, path: Path) -> None:
    path.parent.mkdir(exist_ok=True)
    bpy.ops.object.select_all(action="DESELECT")
    for o in objects.values():
        o.select_set(True)
    bpy.ops.export_scene.gltf(filepath=str(path), export_format="GLB", use_selection=True, export_yup=True, export_texcoords=False,
                              export_vertex_color="ACTIVE", export_all_vertex_colors=False, export_animations=False, export_apply=True)
    print("wrote", path, path.stat().st_size, "bytes,", {n: len(o.data.vertices) for n, o in objects.items()})


def light(at, power, size, colour=(1, 1, 1), to=(0, 0, 0)):
    d = bpy.data.lights.new("l", "AREA")
    d.energy, d.size, d.color = power, size, colour
    o = bpy.data.objects.new("l", d)
    o.location, o.rotation_euler = at, (Vector(to) - Vector(at)).to_track_quat("-Z", "Y").to_euler()
    bpy.context.scene.collection.objects.link(o)


def camera(at, to, lens=50):
    d = bpy.data.cameras.new("c")
    d.lens = lens
    o = bpy.data.objects.new("c", d)
    o.location, o.rotation_euler = at, (Vector(to) - Vector(at)).to_track_quat("-Z", "Y").to_euler()
    bpy.context.scene.collection.objects.link(o)
    bpy.context.scene.camera = o


def render(path: Path, size, samples: int, clear=True) -> None:
    sc = bpy.context.scene
    sc.render.engine, sc.cycles.samples, sc.cycles.use_denoising = "CYCLES", samples, True
    sc.render.resolution_x, sc.render.resolution_y = size
    sc.render.film_transparent = clear
    sc.view_settings.view_transform = "Khronos PBR Neutral"
    sc.render.image_settings.file_format = "WEBP" if path.suffix == ".webp" else "PNG"
    sc.render.image_settings.color_mode, sc.render.image_settings.quality = "RGBA", 82
    sc.render.filepath = str(path.resolve())
    bpy.ops.render.render(write_still=True)
    print("wrote", path, path.stat().st_size, "bytes")


def tinted(colour, rough, metal=0.0):
    """Colour times the stored shading, for the picture."""
    m = material("t", rough, metal)
    nt = m.node_tree
    a, mix = nt.nodes.new("ShaderNodeVertexColor"), nt.nodes.new("ShaderNodeMix")
    a.layer_name, mix.data_type, mix.blend_type = "Color", "RGBA", "MULTIPLY"
    mix.inputs[0].default_value = .6
    mix.inputs["A"].default_value = tuple((c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4) for c in (int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5))) + (1,)
    nt.links.new(a.outputs["Color"], mix.inputs["B"])
    nt.links.new(mix.outputs["Result"], nt.nodes["Principled BSDF"].inputs["Base Color"])
    return m


def placed(o, at, turn=0.0, mat=None):
    c = o.copy()
    if mat:
        c.data = o.data.copy()
        c.data.materials.clear()
        c.data.materials.append(mat)
    c.location, c.rotation_euler, c.hide_render = at, (0, 0, turn), False
    bpy.context.scene.collection.objects.link(c)
    return c


def picture(objects: dict, path: Path, draft: bool) -> None:
    for o in objects.values():
        o.hide_render = True
    look = {"entry_out": tinted("#3f8df5", .42), "entry_find": tinted("#ff7a3d", .42), "entry_rest": tinted("#cfd8d2", .5), "ring": tinted("#19c98a", .25, .5)}
    kinds = ["entry_rest", "entry_out", "entry_out", "entry_rest", "entry_out", "entry_find", "entry_out", "entry_out", "entry_rest", "entry_out"]
    n = 47
    for i in range(n):
        a, k = i / TURN * 2 * math.pi, kinds[(i * 7) % 10]
        lift, out = (.55, .5) if i == n - 1 else (0, 0)              # the newest entry is on its way in
        placed(objects[k], ((R + out) * math.cos(a), (R + out) * math.sin(a), TALL / 2 + .1 + i / TURN * RISE + lift), a, look[k])
    for i in (13, 27, 41):
        placed(objects["ring"], (0, 0, TALL + .22 + i / TURN * RISE), i / TURN * 2 * math.pi, look["ring"])
    sc = bpy.context.scene
    sc.world.node_tree.nodes["Background"].inputs[0].default_value = (.75, .82, .8, 1)
    sc.world.node_tree.nodes["Background"].inputs[1].default_value = .45
    light((7, -9, 11), 1700, 5, (1, .97, .92), (0, 0, 2))
    light((-10, -4, 5), 380, 7, (.75, .9, 1), (0, 0, 2))
    light((-3, 9, 8), 1000, 4, (.8, 1, .92), (0, 0, 2))
    camera((8.6, -12.2, 9.4), (.1, 0, 2.15), 52)
    render(path, (560, 480) if draft else (1400, 1200), 24 if draft else 128)


def look(objects: dict, folder: Path) -> None:
    """All models side by side."""
    folder.mkdir(parents=True, exist_ok=True)
    for o in objects.values():
        o.hide_render = True
    spots = {"entry_out": (-3, 0, 0), "entry_find": (-1, 0, 0), "entry_rest": (1, 0, 0), "cage": (3, 0, 0), "store_foot": (-3, 2.4, -.4), "store_head": (-1, 2.4, -.2), "store_clamp": (1, 2.4, 0)}
    for name, at in spots.items():
        placed(objects[name], at, -math.pi / 2 - .35)
    placed(objects["entry_rest"], (3, 0, 0), -math.pi / 2 - .35)
    light((3, -7, 7), 700, 4)
    light((-6, -3, 3), 200, 4)
    camera((1.5, -8.5, 4.6), (0, .8, 0), 50)
    render(folder / "models.png", (1100, 620), 24, False)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--picture", action="store_true")
    ap.add_argument("--draft", action="store_true", help="small and quick picture")
    ap.add_argument("--look", type=Path)
    ap.add_argument("--out", type=Path, default=WEB)
    a = ap.parse_args()
    objects = build()
    export(objects, a.out / "log.glb")
    if a.look:
        look(objects, a.look)
    if a.picture or a.draft:
        picture(objects, a.out / ("draft.png" if a.draft else "log.webp"), a.draft)


if __name__ == "__main__":
    main()
