use oci_distribution::annotations;

use oci_distribution::manifest;

use crate::{
    build_wasm_image, parse_annotations, parse_annotations_and_insert_image_title, ConfigMediaType,
};

#[test]
fn simple_annotations_test_1() {
    let s = ["aaa=bbb", "ccc=ddd", "eee=fff", "a=b=c"];
    let ret = parse_annotations(&s).unwrap();
    assert_eq!(ret.get("aaa"), Some(&"bbb".to_owned()));
    assert_eq!(ret.get("ccc"), Some(&"ddd".to_owned()));
    assert_eq!(ret.get("eee"), Some(&"fff".to_owned()));
    assert_eq!(ret.get("a"), Some(&"b=c".to_owned()));
}

#[test]
#[should_panic(expected = "Annotations should be like")]
fn simple_annotations_test_2() {
    let s = ["aaa"];
    parse_annotations(&s).unwrap();
}

#[test]
fn test_with_title_insertion_1() {
    let s = ["aaa=bbb", "ccc=ddd", "eee=fff", "a=b=c"];
    let ret = parse_annotations_and_insert_image_title(&s, "module-name".into()).unwrap();
    assert_eq!(
        ret.get(&annotations::ORG_OPENCONTAINERS_IMAGE_TITLE.to_owned()),
        Some(&"module-name".to_owned())
    );
}

#[test]
fn test_with_title_insertion_2() {
    let s = [
        "aaa=bbb",
        "ccc=ddd",
        "eee=fff",
        "a=b=c",
        "org.opencontainers.image.title=module-name-1",
    ];
    let ret = parse_annotations_and_insert_image_title(&s, "module-name".into()).unwrap();
    assert_eq!(
        ret.get(&annotations::ORG_OPENCONTAINERS_IMAGE_TITLE.to_owned()),
        Some(&"module-name-1".to_owned())
    );
}

#[test]
fn wasm_config_media_type_is_the_default() {
    assert_eq!(ConfigMediaType::default(), ConfigMediaType::Wasm);
    let (layers, config, image_manifest) = build_wasm_image(None, b"module", ConfigMediaType::Wasm);
    assert_eq!(config.media_type, manifest::WASM_CONFIG_MEDIA_TYPE);
    assert_eq!(
        image_manifest.config.media_type,
        manifest::WASM_CONFIG_MEDIA_TYPE
    );
    assert_eq!(layers.len(), 1);
    assert_eq!(layers[0].media_type, manifest::WASM_LAYER_MEDIA_TYPE);
}

#[test]
fn oci_image_config_media_type_for_containerd() {
    let (layers, config, image_manifest) =
        build_wasm_image(None, b"module", ConfigMediaType::OciImage);
    assert_eq!(config.media_type, manifest::IMAGE_CONFIG_MEDIA_TYPE);
    assert_eq!(
        image_manifest.config.media_type,
        "application/vnd.oci.image.config.v1+json"
    );
    // The module stays a wasm layer, so pull_wasm_image still finds it
    assert_eq!(layers.len(), 1);
    assert_eq!(layers[0].media_type, manifest::WASM_LAYER_MEDIA_TYPE);
    assert_eq!(
        image_manifest.layers[0].media_type,
        manifest::WASM_LAYER_MEDIA_TYPE
    );
    assert_eq!(layers[0].data, b"module");
}
