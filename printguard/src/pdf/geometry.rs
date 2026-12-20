use std::collections::HashSet;

use lopdf::{Dictionary, Document, Object, ObjectId};

use crate::config::QrCorner;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PageBox {
    pub llx: f32,
    pub lly: f32,
    pub urx: f32,
    pub ury: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VisualTransform {
    pub visual_width: f32,
    pub visual_height: f32,
    /// PDF `a b c d e f cm` matrix mapping visual (u, v) -> PDF user space (x, y).
    pub cm: [f32; 6],
    pub rotate_deg: u16,
}

impl VisualTransform {
    pub fn from_box_and_rotate(b: PageBox, rotate_raw: i64) -> Self {
        let bw = b.urx - b.llx;
        let bh = b.ury - b.lly;
        let norm = ((rotate_raw % 360) + 360) % 360;
        match norm {
            90 => Self {
                visual_width: bh,
                visual_height: bw,
                cm: [0.0, 1.0, -1.0, 0.0, b.urx, b.lly],
                rotate_deg: 90,
            },
            180 => Self {
                visual_width: bw,
                visual_height: bh,
                cm: [-1.0, 0.0, 0.0, -1.0, b.urx, b.ury],
                rotate_deg: 180,
            },
            270 => Self {
                visual_width: bh,
                visual_height: bw,
                cm: [0.0, -1.0, 1.0, 0.0, b.llx, b.ury],
                rotate_deg: 270,
            },
            _ => Self {
                visual_width: bw,
                visual_height: bh,
                cm: [1.0, 0.0, 0.0, 1.0, b.llx, b.lly],
                rotate_deg: 0,
            },
        }
    }

    /// Computes bottom-left (u0, v0) of a badge of size (badge_w, badge_h) inside the visual page.
    pub fn place_badge(
        &self,
        corner: QrCorner,
        badge_w: f32,
        badge_h: f32,
        margin: f32,
    ) -> (f32, f32) {
        let m_x = margin.min((self.visual_width - badge_w).max(0.0) * 0.5);
        let m_y = margin.min((self.visual_height - badge_h).max(0.0) * 0.5);
        match corner {
            QrCorner::BottomRight => ((self.visual_width - badge_w - m_x).max(0.0), m_y),
            QrCorner::BottomLeft => (m_x, m_y),
            QrCorner::TopRight => (
                (self.visual_width - badge_w - m_x).max(0.0),
                (self.visual_height - badge_h - m_y).max(0.0),
            ),
            QrCorner::TopLeft => (m_x, (self.visual_height - badge_h - m_y).max(0.0)),
        }
    }
}

pub fn resolve_page_geometry(doc: &Document, page_id: ObjectId) -> (PageBox, i64) {
    let crop = find_inherited_box(doc, page_id, b"CropBox");
    let media = find_inherited_box(doc, page_id, b"MediaBox");
    let page_box = crop.or(media).unwrap_or(PageBox {
        llx: 0.0,
        lly: 0.0,
        urx: 612.0,
        ury: 792.0,
    });
    let rotate = find_inherited_int(doc, page_id, b"Rotate").unwrap_or(0);
    (page_box, rotate)
}

fn find_inherited_box(doc: &Document, start_id: ObjectId, key: &[u8]) -> Option<PageBox> {
    walk_page_ancestors(doc, start_id, |dict| {
        let obj = resolve_obj(doc, dict.get(key).ok()?)?;
        let arr = obj.as_array().ok()?;
        if arr.len() != 4 {
            return None;
        }
        let nums: Option<Vec<f32>> = arr.iter().map(|o| obj_to_f32(doc, o)).collect();
        let n = nums?;
        if !n.iter().all(|v| v.is_finite()) {
            return None;
        }
        let (llx, urx) = (n[0].min(n[2]), n[0].max(n[2]));
        let (lly, ury) = (n[1].min(n[3]), n[1].max(n[3]));
        if (urx - llx) >= 1.0 && (ury - lly) >= 1.0 {
            Some(PageBox { llx, lly, urx, ury })
        } else {
            None
        }
    })
}

fn find_inherited_int(doc: &Document, start_id: ObjectId, key: &[u8]) -> Option<i64> {
    walk_page_ancestors(doc, start_id, |dict| {
        let obj = resolve_obj(doc, dict.get(key).ok()?)?;
        obj.as_i64().ok()
    })
}

pub fn walk_page_ancestors<T, F>(doc: &Document, start_id: ObjectId, mut f: F) -> Option<T>
where
    F: FnMut(&Dictionary) -> Option<T>,
{
    let mut current = Some(start_id);
    let mut visited = HashSet::new();
    while let Some(id) = current {
        if !visited.insert(id) || visited.len() > 64 {
            break;
        }
        let dict = doc.get_dictionary(id).ok()?;
        if let Some(val) = f(dict) {
            return Some(val);
        }
        current = dict.get(b"Parent").ok().and_then(|o| o.as_reference().ok());
    }
    None
}

fn resolve_obj<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Object> {
    match obj {
        Object::Reference(id) => doc.get_object(*id).ok(),
        other => Some(other),
    }
}

fn obj_to_f32(doc: &Document, obj: &Object) -> Option<f32> {
    match resolve_obj(doc, obj)? {
        Object::Integer(i) => Some(*i as f32),
        Object::Real(r) => Some(*r),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotate_matrices_preserve_positive_det_and_map_corners() {
        let b = PageBox {
            llx: 36.0,
            lly: 50.0,
            urx: 648.0,
            ury: 842.0,
        };
        for rot in [0i64, 90, 180, 270, -90, 450] {
            let xf = VisualTransform::from_box_and_rotate(b, rot);
            let [a, b_m, c, d, e, f] = xf.cm;
            let det = a * d - b_m * c;
            assert!((det - 1.0).abs() < 1e-5, "rot={rot} det={det}");
            for (u, v) in [
                (0.0, 0.0),
                (xf.visual_width, 0.0),
                (0.0, xf.visual_height),
                (xf.visual_width, xf.visual_height),
            ] {
                let x = a * u + c * v + e;
                let y = b_m * u + d * v + f;
                assert!(
                    x >= b.llx - 1e-3 && x <= b.urx + 1e-3,
                    "rot={rot} x={x} out of [{}, {}]",
                    b.llx,
                    b.urx
                );
                assert!(
                    y >= b.lly - 1e-3 && y <= b.ury + 1e-3,
                    "rot={rot} y={y} out of [{}, {}]",
                    b.lly,
                    b.ury
                );
            }
        }
    }
}
