pub const MAX_BLOCKS: usize = 40000;

pub fn generate(shape: &str, args: &[i32]) -> Result<Vec<(i32, i32, i32)>, String> {
    let mut out = match shape {
        "fill" | "box" | "wall" | "floor" => cuboid(shape, args)?,
        "sphere" | "ball" | "dome" => sphere(shape, args)?,
        "cyl" | "cylinder" => cylinder(args)?,
        _ => return Err(format!("forme inconnue: {}", shape)),
    };
    if out.is_empty() {
        return Err("aucun bloc généré".to_string());
    }
    out.sort_unstable_by_key(|&(x, y, z)| (x, z, y));
    out.dedup();
    Ok(out)
}

fn cuboid(shape: &str, args: &[i32]) -> Result<Vec<(i32, i32, i32)>, String> {
    let (x1, y1, z1, x2, y2, z2) = six(args)?;
    let (xa, xb) = minmax(x1, x2);
    let (ya, yb) = minmax(y1, y2);
    let (za, zb) = minmax(z1, z2);
    let mut v = Vec::new();
    for x in xa..=xb {
        for y in ya..=yb {
            for z in za..=zb {
                let on_x = x == xa || x == xb;
                let on_y = y == ya || y == yb;
                let on_z = z == za || z == zb;
                let keep = match shape {
                    "fill" => true,
                    "box" => on_x || on_y || on_z,
                    "wall" => on_x || on_z,
                    "floor" => y == ya,
                    _ => unreachable!(),
                };
                if keep {
                    v.push((x, y, z));
                    if v.len() > MAX_BLOCKS {
                        return Err(format!("trop gros (> {} blocs)", MAX_BLOCKS));
                    }
                }
            }
        }
    }
    Ok(v)
}

fn sphere(shape: &str, args: &[i32]) -> Result<Vec<(i32, i32, i32)>, String> {
    let (cx, cy, cz, r) = four(args)?;
    if r < 0 {
        return Err("rayon >= 0".to_string());
    }
    let r2 = (r as i64) * (r as i64);
    let inner = (r - 1).max(0) as i64;
    let ri2 = inner * inner;
    let mut v = Vec::new();
    for dx in -r..=r {
        for dy in -r..=r {
            for dz in -r..=r {
                if shape == "dome" && dy < 0 {
                    continue;
                }
                let d2 = (dx as i64) * (dx as i64)
                    + (dy as i64) * (dy as i64)
                    + (dz as i64) * (dz as i64);
                let keep = match shape {
                    "ball" => d2 <= r2,
                    "sphere" | "dome" => d2 <= r2 && d2 > ri2,
                    _ => unreachable!(),
                };
                if keep {
                    v.push((cx + dx, cy + dy, cz + dz));
                    if v.len() > MAX_BLOCKS {
                        return Err(format!("trop gros (> {} blocs)", MAX_BLOCKS));
                    }
                }
            }
        }
    }
    Ok(v)
}

fn cylinder(args: &[i32]) -> Result<Vec<(i32, i32, i32)>, String> {
    if args.len() != 5 {
        return Err("usage: cyl cx cy cz r h".to_string());
    }
    let (cx, cy, cz, r, h) = (args[0], args[1], args[2], args[3], args[4]);
    if r < 0 || h <= 0 {
        return Err("r >= 0 et h > 0".to_string());
    }
    let r2 = (r as i64) * (r as i64);
    let inner = (r - 1).max(0) as i64;
    let ri2 = inner * inner;
    let mut v = Vec::new();
    for dx in -r..=r {
        for dz in -r..=r {
            let d2 = (dx as i64) * (dx as i64) + (dz as i64) * (dz as i64);
            if d2 <= r2 && d2 > ri2 {
                for y in cy..cy + h {
                    v.push((cx + dx, y, cz + dz));
                    if v.len() > MAX_BLOCKS {
                        return Err(format!("trop gros (> {} blocs)", MAX_BLOCKS));
                    }
                }
            }
        }
    }
    Ok(v)
}

fn six(args: &[i32]) -> Result<(i32, i32, i32, i32, i32, i32), String> {
    if args.len() != 6 {
        return Err("usage: x1 y1 z1 x2 y2 z2".to_string());
    }
    Ok((args[0], args[1], args[2], args[3], args[4], args[5]))
}

fn four(args: &[i32]) -> Result<(i32, i32, i32, i32), String> {
    if args.len() != 4 {
        return Err("usage: cx cy cz r".to_string());
    }
    Ok((args[0], args[1], args[2], args[3]))
}

fn minmax(a: i32, b: i32) -> (i32, i32) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_count() {
        let v = generate("fill", &[0, 0, 0, 2, 2, 2]).unwrap();
        assert_eq!(v.len(), 27);
    }

    #[test]
    fn box_hollow_count() {
        let v = generate("box", &[0, 0, 0, 2, 2, 2]).unwrap();
        assert_eq!(v.len(), 26);
    }

    #[test]
    fn wall_count() {
        let v = generate("wall", &[0, 0, 0, 2, 2, 2]).unwrap();
        assert_eq!(v.len(), 24);
    }

    #[test]
    fn floor_count() {
        let v = generate("floor", &[0, 0, 0, 2, 5, 2]).unwrap();
        assert_eq!(v.len(), 9);
    }

    #[test]
    fn ball_symmetric_and_no_dupes() {
        let v = generate("ball", &[0, 0, 0, 4]).unwrap();
        let mut sorted = v.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), v.len());
        assert!(v.contains(&(0, 0, 0)));
        assert!(v.contains(&(4, 0, 0)));
        assert!(!v.contains(&(4, 4, 4)));
    }

    #[test]
    fn dome_upper_only() {
        let v = generate("dome", &[0, 10, 0, 5]).unwrap();
        assert!(v.iter().all(|&(_, y, _)| y >= 10));
    }

    #[test]
    fn unknown_shape() {
        assert!(generate("pyramid", &[0, 0, 0, 3]).is_err());
    }
}
